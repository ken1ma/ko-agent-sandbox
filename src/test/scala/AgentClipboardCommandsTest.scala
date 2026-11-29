// Tests that the image's clipboard shim serves the clipboard commands that the image's Claude Code runs.
//
// An agent update can spell a command differently, and the shim refuses a spelling it does not know. Claude Code
// then reports "no image in clipboard", with nothing that names the shim. The suite reads the commands from the
// installed bundle and runs each through the installed shim, so such an update fails here first.
//
// The suite reads the screenshot copy, whose one Linux program is xclip. The suite does not read which program
// Claude Code chooses for a text copy, nor its text reads, which the shim refuses by design (doc/plan-clipboard.md,
// "Agents").
//
// The suite reads no other agent. Copilot, the other agent whose commands could change unseen, runs only text copies
// through the shim, from functions of its native module that the suite would have to load through node.
//
// The session test runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *AgentClipboardCommandsTest"

package agentsandbox.launcher

import WithPodman.*

/** The clipboard commands that Claude Code's bundle declares, read from the three declarations that the patterns
  * find. A bundle whose declarations have another form reads as a `Left`: the commands must be measured again. */
object ClaudeCodeClipboardCommands:

  /** One program that reads an image: `list` prints the clipboard's types, and `read` takes a type as its last
    * word. */
  case class ImageReader(list: Vector[String], read: Vector[String])

  /** The readers, and the image subtypes in the order in which Claude Code looks for them in a listing. */
  case class ImagePaste(readers: Vector[ImageReader], subtypes: Vector[String])

  private val Name = """[A-Za-z0-9_$]+"""
  private val Reader = raw"""\{list:\[([^\]]*)\],read:(\[[^\]]*\]|$Name)\}"""

  /** `grep -E` patterns, which `scala.util.matching.Regex` reads alike. */
  val ImagePasteDeclaration = raw"""var $Name=\["xclip"[^;]{0,400}"""
  val CopyDeclaration = """\{"wl-copy":\[\[[^}]{0,300}\}"""
  val ScreenshotCopyDeclaration = """\("xclip",\[[^;]{0,200}\]\)===0\)return\{success:!0,message:"Screenshot copied"""

  private val ImagePasteForm =
    raw"""^var ($Name)=\[([^\]]*)\],$Name=\[((?:$Reader,?)+)\],$Name=\[([^\]]*)\]""".r.unanchored
  private val CopyForm = """^\{"wl-copy":\[\[([^\]]*)\],\[([^\]]*)\]\]""".r.unanchored
  private val ScreenshotCopyForm = raw"""^\("xclip",\[((?:"[^"]*",)+)$Name\]\)""".r.unanchored

  private def unreadable(what: String, declaration: String): String =
    s"Claude Code's bundle declares its $what in a form this suite does not read: measure the commands again " +
      s"(doc/plan-clipboard.md, \"Agents\"), then update the shim and this reading. The declaration:\n$declaration"

  /** The words of one array literal: string literals, and `...name` or `name` for the array that `named` holds. */
  private def words(literal: String, named: Map[String, Vector[String]]): Option[Vector[String]] =
    val items = literal.stripPrefix("[").stripSuffix("]").split(",").toVector.filter(_.nonEmpty)
    val read = items.map: item =>
      if item.length >= 2 && item.startsWith("\"") && item.endsWith("\"") then Some(Vector(item.drop(1).dropRight(1)))
      else named.get(item.stripPrefix("..."))
    Option.when(read.forall(_.nonEmpty))(read.flatten.flatten)

  def imagePaste(declaration: String): Either[String, ImagePaste] =
    val read = declaration match
      case ImagePasteForm(name, shared, readers, _, _, subtypes) =>
        for
          sharedWords <- words(shared, Map.empty)
          named = Map(name -> sharedWords)
          readerWords <- Some(Reader.r.findAllMatchIn(readers).toVector.map: reader =>
            for list <- words(reader.group(1), named); read <- words(reader.group(2), named)
            yield ImageReader(list, read))
          if readerWords.forall(_.nonEmpty)
          subtypeWords <- words(subtypes, Map.empty)
        yield ImagePaste(readerWords.flatten, subtypeWords)
      case _ => None
    read.toRight(unreadable("image readers", declaration))

  /** The arguments of each `wl-copy` call that one copy makes. */
  def wlCopyArguments(declaration: String): Either[String, Vector[Vector[String]]] =
    val read = declaration match
      case CopyForm(clipboard, primary) =>
        for first <- words(clipboard, Map.empty); second <- words(primary, Map.empty) yield Vector(first, second)
      case _ => None
    read.toRight(unreadable("copy commands", declaration))

  /** The arguments that precede the file in the screenshot copy's `xclip` call. */
  def screenshotCopyArguments(declaration: String): Either[String, Vector[String]] =
    val read = declaration match
      case ScreenshotCopyForm(literals) => words(literals.stripSuffix(","), Map.empty)
      case _                            => None
    read.toRight(unreadable("screenshot copy", declaration))

class AgentClipboardCommandsTest extends munit.FunSuite:

  import ClaudeCodeClipboardCommands.*

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  // Claude Code 2.1.332's bundle around its two declarations.
  private val Bundle =
    """let[r,...o]=e;return Jw(r,o,{reject:!1})}var I=["xclip","-selection","clipboard","-o","-t"],y=[{list:""" +
      """[...I,"TARGETS"],read:I},{list:["wl-paste","--list-types"],read:["wl-paste","--type"]}],_=["png",""" +
      """"jpeg","jpg","webp","gif","bmp"];async function A(){let e=s.WAYLAND_DISPLAY?y.toReversed():y;}""" +
      """return!1}var Z={"wl-copy":[[],["--primary"]],xclip:[["-selection","clipboard"],["-selection",""" +
      """"primary"]],xsel:[["--clipboard","--input"],["--primary","--input"]]};async function Q(e,r){}""" +
      """if(r==="linux"){if(await Two("xclip",["-selection","clipboard","-t","image/png","-i",u])===0)return{""" +
      """success:!0,message:"Screenshot copied to clipboard"};return{success:!1}}"""

  private def declared(pattern: String): String =
    val found = pattern.r.findAllIn(Bundle).toVector
    assertEquals(found.length, 1, s"$pattern in the fixture")
    found.head

  test("Claude Code's declarations read as the commands it runs"):
    assertEquals(
      imagePaste(declared(ImagePasteDeclaration)),
      Right(
        ImagePaste(
          Vector(
            ImageReader(
              Vector("xclip", "-selection", "clipboard", "-o", "-t", "TARGETS"),
              Vector("xclip", "-selection", "clipboard", "-o", "-t"),
            ),
            ImageReader(Vector("wl-paste", "--list-types"), Vector("wl-paste", "--type")),
          ),
          Vector("png", "jpeg", "jpg", "webp", "gif", "bmp"),
        ),
      ),
    )
    assertEquals(wlCopyArguments(declared(CopyDeclaration)), Right(Vector(Vector.empty, Vector("--primary"))))
    assertEquals(
      screenshotCopyArguments(declared(ScreenshotCopyDeclaration)),
      Right(Vector("-selection", "clipboard", "-t", "image/png", "-i")),
    )

  test("a declaration in another form asks for a new measurement"):
    def refused(read: Either[String, Any]): Unit =
      assert(read.left.exists(_.contains("measure the commands again")), read.toString)
    // A reader that takes its command from a second variable, and a copy without the primary selection.
    refused(imagePaste("""var I=["xclip","-o"],y=[{list:[...I,"TARGETS"],read:J}],_=["png"]"""))
    refused(imagePaste("""var I=["xclip","-o"]"""))
    refused(wlCopyArguments("""{"wl-copy":[[]]}"""))
    // A screenshot copy whose file is a literal, or not the last word.
    refused(screenshotCopyArguments("""("xclip",["-i","shot.png"])===0)"""))
    refused(screenshotCopyArguments("""("xclip",["-i",u,"-t"])===0)"""))

  test("the image's shim serves each clipboard command that the image's Claude Code declares"):
    requireTestWithPodman()
    val workspaceRoot = scratchWorkspace()
    try
      // A launch without --clipboard starts no relay, so the stand-in below is the only reader of the FIFOs.
      val session = launch(workspaceRoot, workspaceRoot.resolve("session.log"))
      try
        def declaredInImage(pattern: String): String =
          val bundle = "\"$(readlink -f \"$(command -v claude)\")\""
          val found = execSh(session, s"grep -a -o -E '$pattern' $bundle | sort -u")
          assert(found.ok, found.err)
          val lines = found.text.linesIterator.toVector
          assertEquals(lines.length, 1, s"declarations matching $pattern in the image's Claude Code:\n${found.text}")
          lines.head
        val paste = imagePaste(declaredInImage(ImagePasteDeclaration)).fold(fail(_), identity)
        val copies = wlCopyArguments(declaredInImage(CopyDeclaration)).fold(fail(_), identity)
        val screenshotCopy = screenshotCopyArguments(declaredInImage(ScreenshotCopyDeclaration)).fold(fail(_), identity)

        // The stand-in answers as the relay does for a clipboard that holds a PNG, and keeps what a copy sent.
        val dir = ClipboardRelay.SandboxDir
        val standIn = execSh(
          session,
          s"""d=$dir
             |mkdir -p -m 700 $$d && mkfifo -m 600 $$d/req $$d/rsp || exit 1
             |cat > $$d/stand-in <<'EOF'
             |while :; do
             |  {
             |    IFS= read -r line
             |    case $$line in
             |      types) echo image/png > $$0/rsp ;;
             |      'get image/png') echo 'the PNG' > $$0/rsp ;;
             |      'set image/png '*) cat > $$0/copied.png; echo ok > $$0/rsp ;;
             |      'set '*) cat > $$0/copied; echo ok > $$0/rsp ;;
             |      *) : > $$0/rsp ;;
             |    esac
             |  } < $$0/req
             |done
             |EOF
             |nohup sh -c ". $$d/stand-in" $$d >/dev/null 2>&1 </dev/null &
             |""".stripMargin,
        )
        assert(standIn.ok, standIn.err)

        for reader <- paste.readers do
          val listing = exec(session, reader.list*)
          assertEquals((listing.exit, listing.text), (0, "image/png"), s"${reader.list}: ${listing.err}")
          // Claude Code reads the first of its types that the listing holds.
          val offered = paste.subtypes.map("image/" + _).find(listing.text.linesIterator.contains)
          val image = exec(session, (reader.read ++ offered)*)
          assertEquals((image.exit, image.text), (0, "the PNG"), s"${reader.read ++ offered}: ${image.err}")
        for (arguments, index) <- copies.zipWithIndex do
          val copied = execSh(session, s"printf 'copy $index' | wl-copy \"$$@\" && cat $dir/copied", arguments*)
          assertEquals((copied.exit, copied.text), (0, s"copy $index"), s"wl-copy $arguments: ${copied.err}")
        val screenshot = execSh(
          session,
          s"""printf 'a PNG' > /tmp/shot.png && xclip "$$@" /tmp/shot.png && cat $dir/copied.png""",
          screenshotCopy*,
        )
        assertEquals((screenshot.exit, screenshot.text), (0, "a PNG"), s"xclip $screenshotCopy: ${screenshot.err}")
      finally stop(session)
    finally discard(workspaceRoot)
