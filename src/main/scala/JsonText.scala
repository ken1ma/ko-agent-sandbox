// The launcher has no JSON library, so this file holds its JSON reader and writer.
//
// - The reader parses the JSON the launcher reads, such as a plugin manifest and podman's answers.
// - The writer renders the one JSON file the launcher derives from a file it read: the seccomp profile
//   (SeccompProfile). The launcher writes its other output as literal text.

package agentsandbox.launcher

object JsonText:

  enum Json:
    case Obj(fields: Vector[(String, Json)])
    case Arr(items: Vector[Json])
    case Str(value: String)
    case Num(text: String)
    case Bool(value: Boolean)
    case Null

    /** The object's field, if this is an object that has it. For a repeated key, the field is the last
      * one: JavaScript's JSON.parse keeps that value (ECMA-262, ParseJSON), so Claude Code reads it. */
    def field(key: String): Option[Json] = this match
      case Obj(fields) => fields.reverse.collectFirst { case (name, value) if name == key => value }
      case _           => None

  /** The document's one value, or an error that says what made the text not JSON and at which offset. */
  def parse(text: String): Either[String, Json] =
    val parser = Parser(text)
    try
      parser.skipSpace()
      val value = parser.value()
      parser.skipSpace()
      if parser.at < text.length then Left(parser.error("text after the value")) else Right(value)
    catch case ex: Malformed => Left(ex.getMessage)

  /** `value` as a JSON string literal, quotes included. */
  def stringLiteral(value: String): String =
    val out = StringBuilder("\"")
    value.foreach:
      case '"'                => out ++= "\\\""
      case '\\'               => out ++= "\\\\"
      case '\n'               => out ++= "\\n"
      case '\r'               => out ++= "\\r"
      case '\t'               => out ++= "\\t"
      case char if char < ' ' => out ++= f"\\u${char.toInt}%04x"
      case char               => out += char
    out += '"'
    out.toString

  /** The value as JSON text. Each object field and array item goes on a line of its own. A nested value
    * is indented two spaces further, and an empty object or array stays on one line. A number keeps the
    * text it was read as. */
  def render(json: Json): String =
    val out = StringBuilder()
    def quoted(value: String): Unit = out ++= stringLiteral(value)
    def write(value: Json, depth: Int): Unit =
      val inner = "  " * (depth + 1)
      val outer = "  " * depth
      value match
        case Json.Obj(Vector())  => out ++= "{}"
        case Json.Arr(Vector())  => out ++= "[]"
        case Json.Str(text)      => quoted(text)
        case Json.Num(text)      => out ++= text
        case Json.Bool(boolean)  => out ++= boolean.toString
        case Json.Null           => out ++= "null"
        case Json.Obj(fields) =>
          out ++= "{\n"
          fields.zipWithIndex.foreach:
            case ((name, field), index) =>
              out ++= inner
              quoted(name)
              out ++= ": "
              write(field, depth + 1)
              out ++= (if index < fields.length - 1 then ",\n" else "\n")
          out ++= outer + "}"
        case Json.Arr(items) =>
          out ++= "[\n"
          items.zipWithIndex.foreach: (item, index) =>
            out ++= inner
            write(item, depth + 1)
            out ++= (if index < items.length - 1 then ",\n" else "\n")
          out ++= outer + "]"
    write(json, 0)
    out.result()

  private class Malformed(message: String) extends Exception(message)

  private val NumberText = raw"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?".r

  /** How deep objects and arrays may nest. The parser recurses once per level, so deeper text, which a hostile file
    * can hold within any size bound, is refused as not JSON rather than exhausting the stack. */
  val MaxDepth = 256

  private class Parser(text: String):
    var at = 0
    private var depth = 0

    def error(what: String): String = s"not JSON at offset $at: $what"
    private def fail(what: String): Nothing = throw Malformed(error(what))

    def skipSpace(): Unit =
      while at < text.length && " \t\r\n".indexOf(text.charAt(at)) >= 0 do at += 1

    private def peek: Char = if at < text.length then text.charAt(at) else fail("the text ends")

    private def expect(char: Char): Unit =
      if peek != char then fail(s"expected '$char'") else at += 1

    def value(): Json = peek match
      case '{' => nested(obj())
      case '[' => nested(arr())
      case '"' => Json.Str(string())
      case 't' => literal("true", Json.Bool(true))
      case 'f' => literal("false", Json.Bool(false))
      case 'n' => literal("null", Json.Null)
      case _   => number()

    private def nested(parse: => Json): Json =
      if depth >= MaxDepth then fail(s"nested deeper than $MaxDepth levels")
      depth += 1
      try parse
      finally depth -= 1

    private def literal(word: String, json: Json): Json =
      if text.startsWith(word, at) then
        at += word.length
        json
      else fail(s"expected $word")

    private def number(): Json =
      NumberText.findPrefixOf(text.substring(at)) match
        case Some(digits) =>
          at += digits.length
          Json.Num(digits)
        case None => fail("expected a value")

    private def obj(): Json =
      expect('{')
      skipSpace()
      if peek == '}' then
        at += 1
        Json.Obj(Vector.empty)
      else
        val fields = Vector.newBuilder[(String, Json)]
        var more = true
        while more do
          skipSpace()
          val key = string()
          skipSpace()
          expect(':')
          skipSpace()
          fields += key -> value()
          skipSpace()
          if peek == ',' then at += 1
          else
            expect('}')
            more = false
        Json.Obj(fields.result())

    private def arr(): Json =
      expect('[')
      skipSpace()
      if peek == ']' then
        at += 1
        Json.Arr(Vector.empty)
      else
        val items = Vector.newBuilder[Json]
        var more = true
        while more do
          skipSpace()
          items += value()
          skipSpace()
          if peek == ',' then at += 1
          else
            expect(']')
            more = false
        Json.Arr(items.result())

    private def string(): String =
      expect('"')
      val out = StringBuilder()
      while peek != '"' do
        val char = peek
        at += 1
        if char == '\\' then
          val escaped = peek
          at += 1
          escaped match
            case '"' | '\\' | '/' => out += escaped
            case 'b'              => out += '\b'
            case 'f'              => out += '\f'
            case 'n'              => out += '\n'
            case 'r'              => out += '\r'
            case 't'              => out += '\t'
            case 'u' =>
              if at + 4 > text.length then fail("the text ends inside a \\u escape")
              val hex = text.substring(at, at + 4)
              val code =
                try Integer.parseInt(hex, 16)
                catch case _: NumberFormatException => fail(s"bad escape \\u$hex")
              out += code.toChar
              at += 4
            case other => fail(s"bad escape \\$other")
        else if char < ' ' then fail("a control character inside a string")
        else out += char
      at += 1
      out.result()
