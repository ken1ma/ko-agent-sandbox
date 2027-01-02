// What the launcher learns from the host's git about hook directories, with real git and configurations written by
// hand.

package agentsandbox.launcher

import java.nio.file.{Files, Path}

import HostCommands.{currentOs, Os}
import HostGitConfig.Answer

class HostGitConfigTest extends munit.FunSuite:

  // The build sandbox of --run-on-host refuses what macOS's git needs, so these tests run in the container there.
  private lazy val git = HostGitConfig.hostGit.map(_.program)

  private def withTree(files: (String, String)*)(check: Path => Unit): Unit =
    assume(git.nonEmpty, "no git that runs")
    val top = Files.createTempDirectory("host-git-config").toRealPath()
    try
      files.foreach: (name, text) =>
        val file = top.resolve(name)
        Files.createDirectories(file.getParent)
        Files.writeString(file, text)
      check(top)
    finally FileHelper.deleteRecursively(top)

  private def repository(at: String, config: String): Vector[(String, String)] =
    Vector("HEAD" -> "ref: refs/heads/main\n", "objects/x" -> "", "refs/x" -> "", "config" -> config)
      .map((name, text) => s"$at/$name" -> text)

  /** `path` as a configuration file can hold it: git reads a backslash there as the start of an escape. */
  private def inConfig(path: Path): String = path.toString.replace('\\', '/')

  /** Git's variables for a user whose configuration is in `home` only. */
  private def userAt(home: Path)(variables: java.util.Map[String, String]): Unit =
    variables.keySet.removeIf(_.startsWith("GIT_"))
    variables.put("HOME", home.toString)
    variables.put("XDG_CONFIG_HOME", home.resolve("xdg").toString)
    variables.put("GIT_CONFIG_NOSYSTEM", "1")

  /** The answers for the workspace root `ws`, by directory. The configuration of the user who runs the tests can add
    * hook paths of its own. */
  private def answers(top: Path, found: String*): Map[String, Answer] =
    val read = HostGitConfig.read(top.resolve("ws"), found.toVector, git, currentOs).fold(fail(_), identity)
    assertEquals(read.warning, None)
    read.answers.map(answer => answer.directory -> answer).toMap

  /** The answer for the workspace root `ws`, for a user whose home is `home` and whose shell has the variables of `set`
    * too. */
  private def rootAnswer(top: Path, set: (String, String)*): Answer =
    HostGitConfig.read(
      top.resolve("ws"), Vector.empty, git, currentOs,
      variables =>
        userAt(top.resolve("home"))(variables)
        set.foreach(variables.put(_, _)),
    ).fold(fail(_), identity).answers.head

  test("git answers for the root, a repository above it and one below, through an include and a `~`"):
    withTree(
      repository("ws/.git", "[include]\n path = inc\n") ++ repository("ws/lib/.git", "[core]\n hooksPath = .githooks\n")
        ++ repository(".git", "[core]\n hooksPath = ws/parent\n worktree = ../w\n")
        :+ ("ws/.git/inc" -> "[core]\n hooksPath = own hooks\n hooksPath = ~/h\n")*,
    ): top =>
      val read = answers(top, "lib")
      // Git spelled out the `~`, or the launcher left the directory out as one outside the workspace.
      assert(read(".").hooksPaths.contains(".git/inc" -> "own hooks"), read.toString)
      assert(!read(".").hooksPaths.exists(_(1).startsWith("~")), read.toString)
      assert(read("lib").hooksPaths.contains("lib/.git/config" -> ".githooks"), read.toString)
      assert(read("..").hooksPaths.contains(top.resolve(".git/config").toString -> "ws/parent"), read.toString)
      assertEquals(read("..").worktrees, Vector("../w"))

  test("a conditional include counts whether or not its condition holds, under each of its names, and a cycle ends"):
    withTree(
      repository("ws/.git", "[includeIf \"onbranch:release/**\"]\n path = a/inc\n path = b/inc\n") ++ Vector(
        "ws/.git/a/inc" -> "[core]\n hooksPath = release\n[includeIf \"onbranch:x\"]\n path = more\n path = ../a/inc\n",
        "ws/.git/a/more" -> "[core]\n hooksPath = a\n",
        "ws/.git/b/more" -> "[core]\n hooksPath = b\n",
      )*,
    ): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(top.resolve("ws/.git/b/inc"), Path.of("../a/inc"))
      assert(Set("release", "a", "b").subsetOf(answers(top)(".").hooksPaths.map(_(1)).toSet))

  test("each configuration file that a session could write is named, whether or not it exists or sets a hook path"):
    withTree(
      repository("ws/.git", "[include]\n path = ../shared\n[includeIf \"onbranch:x\"]\n path = ../missing/inc\n")
        ++ Vector("ws/shared" -> "[user]\n name = x\n", "user/inc" -> "")*,
    ): top =>
      val read = answers(top)(".")
      assert(Set(".git/config", ".git/../shared").subsetOf(read.read.toSet), read.toString)
      val named = Set(".git/../shared" -> ".git/config", ".git/../missing/inc" -> ".git/config")
      assert(named.subsetOf(read.configs.toSet), read.toString)
      assert(!read.configs.contains(".git/../shared" -> ".git/../shared"), read.toString)
      assertEquals(read.absent, Vector(".git/../missing/inc"))
      Files.writeString(top.resolve("ws/.git/config"), s"[include]\n path = ${inConfig(top.resolve("user/inc"))}\n")
      assert(!answers(top)(".").configs.exists(_(0).contains("user")), "a file outside the workspace")

  test("the answer is an ordinary command's, whatever repository the launcher's environment names"):
    withTree(repository("ws/.git", "[core]\n hooksPath = own\n worktree = ~/w\n") :+ ("other" -> "")*): top =>
      val named = Map("GIT_CONFIG" -> "other", "GIT_DIR" -> "none", "GIT_COMMON_DIR" -> "none")
      val read = HostGitConfig.read(
        top.resolve("ws"), Vector.empty, git, currentOs,
        variables => named.foreach((name, file) => variables.put(name, top.resolve(file).toString)),
      ).fold(fail(_), identity).answers.find(_.directory == ".").get
      assert(read.hooksPaths.contains(".git/config" -> "own"), read.toString)
      Vector("Git_Config" -> true, "GIT_DIR" -> true, "GIT_CONFIG_COUNT" -> false).foreach: (name, removed) =>
        assertEquals(HostGitConfig.namesRepository(name, HostCommands.Os.Windows), removed, name)
      assert(!HostGitConfig.namesRepository("Git_Config", HostCommands.Os.Linux))
      // Git takes a `~` in core.worktree literally.
      assertEquals(read.worktrees, Vector("~/w"))

  test("a user's configuration file that leads into the workspace is named, whether or not it exists or sets anything"):
    withTree("ws/dotfiles/x" -> "", "home/x" -> ""): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      val file = top.resolve("home/.gitconfig")
      Files.createSymbolicLink(file, Path.of("../ws/dotfiles/gitconfig"))
      def named() = HostGitConfig.read(top.resolve("ws"), Vector.empty, git, currentOs, userAt(top.resolve("home")))
        .fold(fail(_), identity).answers.map(answer => answer.directory -> answer.configs)
      val expected = Vector("." -> Vector(file.toString -> file.toString))
      assertEquals(named(), expected, "the file is absent, and the workspace is no repository")
      Files.writeString(top.resolve("ws/dotfiles/gitconfig"), "# nothing\n")
      assertEquals(named(), expected)
      Files.delete(file)
      assertEquals(named(), Vector("." -> Vector.empty))
      // A file outside that includes one in the workspace, whose condition does not hold and which does not exist.
      val shared = top.resolve("ws/shared")
      Files.writeString(file, s"[includeIf \"onbranch:x\"]\n path = $shared\n")
      assertEquals(named(), Vector("." -> Vector("shared" -> file.toString)))
      val home = Map("HOME" -> "/h")
      def documented(more: (String, String)*) = HostGitConfig.documentedUserFiles((home ++ more).get)
      assertEquals(documented(), Vector("/h/.config/git/config", "/h/.gitconfig"))
      assertEquals(documented("XDG_CONFIG_HOME" -> "/x"), Vector("/x/git/config", "/h/.gitconfig"))
      assertEquals(documented("GIT_CONFIG_GLOBAL" -> "/g"), Vector("/g"))

  test("configuration that the environment sets for every git command counts, with the file that it includes"):
    withTree((repository("ws/.git", "") :+ ("ws/shared" -> ""))*): top =>
      val shared = top.resolve("ws/shared")
      val set = Vector("core.hooksPath" -> "own", "include.path" -> shared.toString)
      val read = HostGitConfig.read(
        top.resolve("ws"), Vector.empty, git, currentOs,
        variables =>
          userAt(top)(variables)
          variables.put("GIT_CONFIG_COUNT", set.size.toString)
          set.zipWithIndex.foreach: (setting, index) =>
            variables.put(s"GIT_CONFIG_KEY_$index", setting(0))
            variables.put(s"GIT_CONFIG_VALUE_$index", setting(1)),
      ).fold(fail(_), identity).answers.head
      assertEquals(read.hooksPaths.map(_(1)), Vector("own"))
      assert(read.configs.contains("shared" -> "shared"), read.toString)

  test("a relative file that the environment names is one in each repository's directory"):
    withTree((repository("ws/.git", "") ++ repository("ws/lib/.git", ""))*): top =>
      val read = HostGitConfig.read(
        top.resolve("ws"), Vector("lib"), git, currentOs,
        variables =>
          userAt(top)(variables)
          variables.put("GIT_CONFIG_GLOBAL", "user/config"),
      ).fold(fail(_), identity).answers.map(answer => answer.directory -> answer.configs.map(_(0)).toSet).toMap
      assert(read(".")("user/config") && read("lib")("lib/user/config"), read.toString)

  test("a user's file keeps a `..` of its name, which leads elsewhere after a symlink, and the system's does not"):
    withTree("ws/real/deep/x" -> "", "home/x" -> ""): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(top.resolve("home/link"), top.resolve("ws/real/deep"))
      val up = top.resolve("home/link").toString + "/.."
      def answer(set: (String, String)*) = rootAnswer(top, set*)
      // Nothing is there, so git names no file as read, and a session could make one.
      for (set, file) <- Vector("GIT_CONFIG_GLOBAL" -> s"$up/own", "HOME" -> s"$up/.gitconfig") do
        val read = answer(set -> (if set == "HOME" then up else file))
        assertEquals((read.configs, read.absent), (Vector(file -> file), Vector(file)), set)
      // The shortened name of the system's file is outside the workspace.
      val link = top.resolve("ws/system/..").toString
      assertEquals(answer("GIT_CONFIG_NOSYSTEM" -> "0", "GIT_CONFIG_SYSTEM" -> s"$link/config").configs,
        Vector("config" -> "config"))
      assertEquals(answer("GIT_CONFIG_NOSYSTEM" -> "0", "GIT_CONFIG_SYSTEM" -> s"$up/config").configs, Vector.empty)

  test("Windows reads the name of a variable in any case"):
    withTree("ws/x" -> "", "home/x" -> ""): top =>
      val absent = top.resolve("ws/gitconfig").toString
      def configs(os: HostCommands.Os) = HostGitConfig.read(
        top.resolve("ws"), Vector.empty, git, os,
        variables =>
          userAt(top.resolve("home"))(variables)
          variables.put("Git_Config_Global", absent),
      ).fold(fail(_), identity).answers.head.configs
      assertEquals(configs(HostCommands.Os.Windows), Vector("gitconfig" -> "gitconfig"))
      if currentOs != HostCommands.Os.Windows then assertEquals(configs(currentOs), Vector.empty)

  test("a condition that is not ASCII hides no include"):
    // The UTF-8 bytes of this letter include 0x85, at which a line ends for a regular expression of Java.
    withTree((repository("ws/.git", "[includeIf \"onbranch:\u00c5\"]\n path = inc\n")
      :+ ("ws/.git/inc" -> "[core]\n hooksPath = x\n"))*): top =>
      val read = HostGitConfig.read(top.resolve("ws"), Vector.empty, git, currentOs, userAt(top))
      assertEquals(read.fold(fail(_), identity).answers.head.hooksPaths, Vector(".git/inc" -> "x"))

  test("a path that is not valid UTF-8 is refused, and another such value is not"):
    withTree(repository("ws/.git", "")*): top =>
      val config = top.resolve("ws/.git/config")
      def written(key: String) = Files.write(config, s"[core]\n $key = x\u00ff\n".getBytes("ISO-8859-1"))
      written("editor")
      answers(top)
      written("data = /srv/x")
      answers(top)
      for key <- Vector("hooksPath", "editor = ./x") do
        written(key)
        val refusal = HostGitConfig.read(top.resolve("ws"), Vector.empty, git, currentOs)
        assert(refusal.left.exists(_.contains("not valid UTF-8")), refusal.toString)

  test("a configuration that changes between git's two answers is refused"):
    withTree(repository("ws/.git", "")*): top =>
      assume(!scala.util.Properties.isWin, "the stand-in for git is a shell script")
      val script = top.resolve("git")
      // The first answer has a hook path, and the second has none.
      val listed = raw"printf 'file:.git/config\0core.hookspath\nx\0'"
      Files.writeString(script, s"#!/bin/sh\ncase \"$$*\" in *--list*) $listed ;; esac\n")
      script.toFile.setExecutable(true)
      val refusal = HostGitConfig.read(top.resolve("ws"), Vector.empty, Some(script), currentOs)
      assert(refusal.left.exists(_.contains("changed while git read it")), refusal.toString)

  test("a repository above names each of its paths that leads into the workspace, with and without git"):
    withTree(
      repository("disk/home.git", "[core]\n hooksPath = linked\n")
        ++ repository("ws/lib/.git", "[core]\n hooksPath = own\n")
        ++ Vector(".git" -> "gitdir: disk/home.git\n", "ws/scripts/x" -> "", "disk/plain/x" -> "")*,
    ): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      def leadsIn(git: Option[Path]) =
        HostGitConfig.read(top.resolve("ws"), Vector("lib"), git, currentOs, userAt(top)).fold(fail(_), identity)
          .answers.map(answer => answer.directory -> answer.leadsIn).filter(_(1).nonEmpty)
      assertEquals(leadsIn(git), Vector.empty)
      Files.createSymbolicLink(top.resolve("disk/home.git/hooks"), top.resolve("ws/scripts"))
      Files.createSymbolicLink(top.resolve("linked"), top.resolve("ws/scripts"))
      val hooks = top.resolve("disk/home.git/hooks").toString
      assertEquals(leadsIn(git), Vector(".." -> Vector(hooks, top.resolve("linked").toString)))
      // Without git, the launcher reads no configuration.
      assertEquals(leadsIn(None), Vector(".." -> Vector(hooks)))

  test("each link in a gitdir that leads into the workspace is named, whether or not its target exists"):
    withTree(
      Vector(".git", "ws/.git", "ws/lib/.git").flatMap(repository(_, "")) ++ repository("ws/.git/modules/sub", "")
        ++ Vector("ws/main/.git/logs/x" -> "", "outer/x" -> "")*,
    ): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      def leadsIn(git: Option[Path]) =
        HostGitConfig.read(top.resolve("ws"), Vector("lib"), git, currentOs, userAt(top)).fold(fail(_), identity)
          .answers.flatMap(_.leadsIn).toSet
      def linked(entry: String, target: String, expected: Boolean) =
        val link = top.resolve(entry)
        val kept = top.resolve("kept")
        val exists = Files.exists(link)
        if exists then Files.move(link, kept)
        Files.createDirectories(link.getParent)
        Files.createSymbolicLink(link, Path.of(target))
        val spelled = if entry.startsWith("ws/") then entry.stripPrefix("ws/") else link.toString
        for asked <- Vector(git, None) do
          assertEquals(leadsIn(asked)(spelled), expected, s"$entry -> $target, git: $asked")
        Files.delete(link)
        if exists then Files.move(kept, link)
      val missing = top.resolve("ws/missing").toString
      val names = Vector(
        "config", "config.worktree", "refs", "packed-refs", "objects", "objects/info/alternates", "objects/pack",
        "hooks/x", "info/attributes", "rebase-merge", "sequencer/todo", "modules/other", "worktrees/w/config.worktree",
        "of-a-later-git",
      )
      for gitdir <- Vector(".git", "ws/.git", "ws/lib/.git"); name <- names do
        linked(s"$gitdir/$name", missing, expected = true)
      linked("ws/.git/modules/sub/hooks/x", missing, expected = true)
      linked("ws/.git/info/x", "../../data", expected = true)
      linked("ws/.git/info/x", top.resolve("ws").toString, expected = true)
      // A link out of the workspace, and one that stays in the `.git`.
      linked("ws/.git/x", "../../outer", expected = false)
      linked("ws/.git/x", top.resolve("outer").toString, expected = false)
      linked("ws/.git/x", "refs", expected = false)
      // A session can move `main/`, and point `way` elsewhere.
      linked("ws/lib/.git/logs", "../../main/.git/logs", expected = true)
      Files.createSymbolicLink(top.resolve("ws/way"), top.resolve("outer"))
      linked("ws/.git/x", "../way", expected = true)

  test("the configuration of a gitdir that git does not accept counts, and so does a linked worktree's"):
    withTree(
      repository("ws/.git", "[core]\n hooksPath = own\n[filter \"f\"]\n clean = ./clean.sh\n[include]\n path = inc\n")
        ++ repository("ws/.git/worktrees/w", "") ++ Vector("home/x" -> "")*,
    ): top =>
      val absolute = inConfig(top.resolve("ws/shared"))
      Files.writeString(top.resolve("ws/.git/worktrees/w/config.worktree"),
        s"[core]\n hooksPath = $absolute\n hooksPath = .\n")
      def found() =
        val read = rootAnswer(top)
        (read.hooksPaths.map(_(1)).toSet, read.commands.map(_(1)), read.read.contains(".git/config"))
      val expected = (Set("own", absolute), Vector("./clean.sh"), true)
      assertEquals(found(), expected)
      // A session can remove an empty `refs/`, and make it again after the launch.
      FileHelper.deleteRecursively(top.resolve("ws/.git/refs"))
      assertEquals(found(), expected)
      // With `git-write` under the FUSE backend, it can do the same with the `HEAD`.
      Files.delete(top.resolve("ws/.git/HEAD"))
      assertEquals(found(), expected)

  test("a store of references or objects that a setting puts into the workspace is named"):
    withTree(repository("ws/.git", "[extensions]\n refStorage = files\n") ++ repository("ws/lib/.git", "")*): top =>
      assume(!scala.util.Properties.isWin, "the stand-in for git is a shell script")
      // Git takes a path in the first setting from 2.54, and in the second from 2.98.
      val script = top.resolve("git")
      def setting(key: String, value: String) = raw"file:.git/config\0extensions.$key\n$value\0"
      val listed = setting("refstorage", s"files://$top/ws/refs") + setting("objectstorage", "files://../objects") +
        setting("refstorage", s"files://$top/outer") + setting("refstorage", "reftable")
      Files.writeString(script, s"#!/bin/sh\ncase \"$$*\" in *--list*) printf '$listed' ;; esac\n")
      script.toFile.setExecutable(true)
      val read = HostGitConfig.read(top.resolve("ws"), Vector.empty, Some(script), currentOs).fold(fail(_), identity)
      assertEquals(read.answers.head.leadsIn, Vector("refs", ".git/../objects"))

  test("a script in the workspace that a command in a setting or a variable runs is named"):
    withTree(
      repository(
        "ws/.git",
        "[hook \"a\"]\n command = ./ci/lint.sh\n[filter \"f\"]\n clean = node ci/missing.js %f a.txt\n" +
          "[core]\n fsmonitor = ~/fs.sh\n[alias]\n d = !./deploy.sh\n" +
          "[x]\n tool = ci/lint.sh\n data = ci/data\n absent = ci/absent\n" +
          " cc = perl -I lib ci/cc.pl ci/data\n text = sh a.b\n" +
          "[diff \"d\"]\n textconv = ./node_modules/.bin/conv\n command = ./out x\n[pager]\n log = less\n",
      ) ++ Vector(
        "ws/ci/lint.sh", "ws/ci/data", "ws/ci/cc.pl", "ws/deploy.sh", "ws/node_modules/.bin/conv", "home/x", "outer",
      )
        .map(_ -> "")*,
    ): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      for name <- Vector("ws/ci/lint.sh", "ws/deploy.sh", "ws/node_modules/.bin/conv", "outer") do
        top.resolve(name).toFile.setExecutable(true)
      Files.createSymbolicLink(top.resolve("ws/out"), top.resolve("outer"))
      Files.createSymbolicLink(top.resolve("home/fs.sh"), top.resolve("ws/fs.sh"))
      val home = top.resolve("home")
      val read = rootAnswer(top, "GIT_EDITOR" -> "sh ed.sh")
      val config = ".git/config"
      assertEquals(
        read.commands.toSet,
        Set(config -> "./ci/lint.sh", config -> "ci/missing.js", config -> s"$home/fs.sh", config -> "ci/lint.sh",
          config -> "ci/cc.pl", "$GIT_EDITOR" -> "ed.sh"),
      )
      assertEquals(read.links, Vector(config -> "out"))

  test("a link to a program outside is named, whether or not the program exists, and a missing one is a file"):
    withTree(repository("ws/.git", "[hook \"a\"]\n command = v/bin/python x.py\n") :+ ("out/python" -> "")*): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createDirectories(top.resolve("home"))
      def found() =
        val read = rootAnswer(top)
        (read.commands.map(_(1)), read.links.map(_(1)))
      assertEquals(found(), (Vector("v/bin/python", "x.py"), Vector.empty))
      Files.createDirectories(top.resolve("ws/v/bin"))
      Files.createSymbolicLink(top.resolve("ws/v/bin/python"), Path.of("python3"))
      Files.createSymbolicLink(top.resolve("ws/v/bin/python3"), top.resolve("out/python"))
      assertEquals(found(), (Vector("x.py"), Vector("v/bin/python", "v/bin/python3")))
      Files.delete(top.resolve("out/python"))
      assertEquals(found(), (Vector("x.py"), Vector("v/bin/python", "v/bin/python3")))
      FileHelper.deleteRecursively(top.resolve("ws/v"))
      Files.createSymbolicLink(top.resolve("ws/v"), top.resolve("out"))
      assertEquals(found(), (Vector("x.py"), Vector("v")))

  test("a template directory is named where it, or a link in it or in its hooks directory, leads in"):
    withTree("ws/tpl/x" -> "", "home/tpl/hooks/x" -> "", "home/other/x" -> ""): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(top.resolve("home/tpl/hooks/post-checkout"), top.resolve("ws/post-checkout"))
      val config = top.resolve("home/.gitconfig")
      def templates(set: (String, String)*) = rootAnswer(top, set*).templates
      Files.writeString(config, "[init]\n templateDir = ~/../ws/tpl\n templateDir = ~/tpl\n templateDir = ~/other\n")
      val home = top.resolve("home").toString
      assertEquals(templates(), Vector(config.toString -> s"$home/../ws/tpl", config.toString -> s"$home/tpl"))
      Files.writeString(config, "[init]\n templateDir =\n")
      assertEquals(templates("GIT_TEMPLATE_DIR" -> s"$top/ws/tpl"), Vector("$GIT_TEMPLATE_DIR" -> s"$top/ws/tpl"))

  test("what a template's own configuration names counts, since git copies it into each new repository"):
    withTree("ws/x" -> "", "home/.gitconfig" -> "[init]\n templateDir = ~/tpl\n", "other/x" -> ""): top =>
      def answer(set: (String, String)*) = rootAnswer(top, set*)
      Vector("home/tpl", "other").foreach: template =>
        val ws = inConfig(top.resolve("ws"))
        val text = s"[core]\n hooksPath = $ws/$template\n hooksPath = .\n[include]\n path = $ws/inc\n"
        Files.writeString(Files.createDirectories(top.resolve(template)).resolve("config"), text)
      val read = answer("GIT_TEMPLATE_DIR" -> top.resolve("other").toString)
      assertEquals(
        read.hooksPaths.toSet,
        Set("home/tpl", "other").map: template =>
          top.resolve(template).resolve("config").toString -> s"${inConfig(top)}/ws/$template",
      )
      assertEquals(read.configs.map(_(0)).distinct, Vector("inc"))

  test("an empty hook path is left out, and an optional one is read as git reads it"):
    withTree(repository("ws/.git", "[core]\n hooksPath =\n hooksPath = \":(optional)~/hk\"\n")*): top =>
      assume(!scala.util.Properties.isWin, "the stand-in for git is a shell script")
      Files.writeString(top.resolve(".gitconfig"), "")
      def paths(git: Option[Path]) =
        HostGitConfig.read(top.resolve("ws"), Vector.empty, git, currentOs, userAt(top)).fold(fail(_), identity)
          .answers.head.hooksPaths.map(_(1))
      Files.createDirectories(top.resolve("ws/hk"))
      Files.createSymbolicLink(top.resolve("hk"), top.resolve("ws/hk"))
      assert(Set(Vector(":(optional)~/hk"), Vector(top.resolve("hk").toString))(paths(git)), paths(git).toString)
      // Git 2.52 and later leave out a setting whose directory does not exist, and read `:(optional).` as `.`.
      val script = top.resolve("git")
      val listed = raw"printf 'file:.git/config\0core.hookspath\n:(optional)hk\0'"
      val read = raw"printf 'command line:\0ko.known\n.\0command line:\0ko.path\nhk\0'"
      Files.writeString(script, s"#!/bin/sh\ncase \"$$*\" in *--list*) $listed ;; *ko.path=hk*) $read ;; esac\n")
      script.toFile.setExecutable(true)
      assertEquals(paths(Some(script)), Vector("hk"))

  test("a `.git` file that names no gitdir makes no repository, in the root too"):
    withTree(
      Vector("ws/.git", "ws/stale/.git", ".git").map(_ -> "gitdir: nowhere\n")
        ++ Vector("ws/junk/.git" -> "junk", "ws/linked/.git" -> "gitdir: ../real\n")
        ++ Vector("ws/half/.git" -> "gitdir: ../part\n", "ws/part/config" -> "[core]\n hooksPath = own\n")
        ++ repository("ws/real", "[core]\n hooksPath = own\n")*,
    ): top =>
      val asked = Vector("stale", "junk", "linked", "half")
      val read = answers(top, asked*)
      assertEquals(read.keySet.intersect(asked.toSet ++ Set(".", "..")), Set(".", "linked", "half"))
      assert(read("linked").hooksPaths.contains("real/config" -> "own"), read.toString)
      // Git does not accept this gitdir, so its answer lacks the `config`, which the launcher reads by its path.
      assert(read("half").hooksPaths.contains("part/config" -> "own"), read.toString)

  test("a git that does not run is none, and Apple's is not started without the developer tools"):
    val apple = Path.of("/usr/bin/git")
    def asked(os: Os, git: Path, fails: String) =
      val commands = Vector.newBuilder[String]
      val found = HostGitConfig.runningGit(
        os, git,
        command =>
          commands += command.head
          HostCommands.Run(if command.head == fails then 1 else 0, "git version 2\n".getBytes, ""),
      )
      (found, commands.result())
    val select = "/usr/bin/xcode-select"
    assertEquals(asked(Os.Mac, apple, fails = select), (None, Vector(select)))
    val runs = Some(HostGitConfig.Git(apple, "git version 2"))
    assertEquals(asked(Os.Mac, apple, fails = ""), (runs, Vector(select, apple.toString)))
    assertEquals(asked(Os.Linux, apple, fails = apple.toString), (None, Vector(apple.toString)))

  test("a hook directory outside the workspace is left out, unless a link of it leads in"):
    withTree(
      repository("ws/.git", "")
        ++ Vector("out/pre-commit" -> "", "linked/x" -> "", "ws/tools/pre-commit" -> "", "through/x" -> "")*,
    ): top =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(top.resolve("linked/pre-commit"), Path.of("../ws/tools/pre-commit"))
      Files.createSymbolicLink(top.resolve("ws/leads-out"), top.resolve("out"))
      Files.createSymbolicLink(top.resolve("through/hooks"), top.resolve("ws/leads-out"))
      val leadIn = Vector("linked", "ws/tools", "through/hooks")
      (leadIn.map(_ -> true) ++ Vector("out", "absent").map(_ -> false)).foreach: (hooks, reported) =>
        val path = top.resolve(hooks).toString
        Files.writeString(top.resolve("ws/.git/config"), s"[core]\n hooksPath = $path\n")
        assertEquals(answers(top)(".").hooksPaths.exists(_(1) == path), reported, hooks)

  test("each repository that git cannot read is refused by name, and a missing git gives a warning"):
    withTree(
      repository("ws/.git", "[core\n") ++ repository("ws/lib/.git", "")
        ++ repository("ws/a/.git", "[core]\n hooksPath\n")*,
    ): top =>
      val root = top.resolve("ws")
      val refusal = HostGitConfig.read(root, Vector("a", "lib"), git, currentOs).swap.getOrElse(fail("no refusal"))
      val lines = refusal.linesIterator.toVector
      assert(lines.head.startsWith("error: git could not read the configuration"), refusal)
      assert(lines(1).startsWith(s"  $root: fatal: "), refusal)
      assert(lines(2).startsWith(s"  ${root.resolve("a")}: "), refusal)
      assertEquals(lines.size, 4, refusal)
      val without = HostGitConfig.read(root, Vector("lib"), None, currentOs).fold(fail(_), identity)
      assertEquals(without.answers, Vector.empty)
      assert(without.warning.exists(_.startsWith("found no git that runs on PATH")), without.toString)
      FileHelper.deleteRecursively(root.resolve(".git"))
      // Without a repository, only a user with a Git configuration gets the warning, a dangling link included.
      val home = Files.createDirectories(top.resolve("home"))
      def warned() = HostGitConfig.read(root, Vector.empty, None, currentOs, userAt(home))
        .fold(fail(_), identity).warning.isDefined
      assert(!warned())
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(home.resolve(".gitconfig"), root.resolve("absent"))
      assert(warned())

  test("a user's broken configuration, which git reads in every repository, is refused with git's message"):
    withTree(repository("ws/.git", "") :+ ("home/.gitconfig" -> "[broken\n")*): top =>
      val refusal = HostGitConfig.read(top.resolve("ws"), Vector.empty, git, currentOs, userAt(top.resolve("home")))
        .swap.getOrElse(fail("not refused"))
      assertEquals(
        refusal,
        "error: git could not name the configuration files that it reads: fatal: bad config line 1 in file " +
          s"${top.resolve("home/.gitconfig")}\nFix what git reports, then launch again.",
      )

  test("the answers go to the guard as lines after their repository's, encoded"):
    val answer = Answer(
      "../..", Vector("/home/u/.gitconfig"), Vector("x y" -> ".git/config"), Vector("late"),
      Vector("/home/u/.gitconfig" -> "my hooks"), Vector("/home/u/.gitconfig" -> "/w/tpl"), Vector("../w"),
      Vector("$EDITOR" -> "ed.sh"), Vector("/g" -> "v/python"), Vector("/w/.git/hooks"),
    )
    assertEquals(
      FileRules.withRepositories("read-only x\nrepository old answered\n", Vector("lib"), Vector(answer)),
      """read-only x
        |repository lib
        |repository ../.. answered
        |repository ../.. read /home/u/.gitconfig
        |repository ../.. config x%20y .git/config
        |repository ../.. absent late
        |repository ../.. hooks-path /home/u/.gitconfig my%20hooks
        |repository ../.. template /home/u/.gitconfig /w/tpl
        |repository ../.. worktree ../w
        |repository ../.. command %24EDITOR ed.sh
        |repository ../.. link /g v/python
        |repository ../.. leads-in /w/.git/hooks
        |""".stripMargin,
    )

  test("an answer that is not git's form is refused"):
    def parsed(text: String) = HostGitConfig.parse(text.getBytes("UTF-8"))
    assertEquals(parsed("file:a\u0000core.hookspath\nb\nc\u0000").map(_.map(_.value)), Right(Vector("b\nc")))
    assertEquals(parsed("file:a\u0000core.bare\u0000").map(_.map(_.value)), Right(Vector("")))
    for odd <- Vector("file:a\u0000", "x") do assert(parsed(odd).isLeft, odd)
