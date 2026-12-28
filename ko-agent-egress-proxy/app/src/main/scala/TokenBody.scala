// The body of a token or revoke request, or of a response to a checked request (doc/login-brokering-internals.md, "The
// checks of a brokered login's traffic"): a JSON object or a form, read whole.
//
// - The reader is strict. Where a lenient receiver could read a body in a second way, such as by the last of two
//   members of one name, the proxy cannot say which way its receiver reads the body, so the proxy refuses it.
// - A replacement changes only the spelling of the value that it replaces, so every other byte passes as sent.
// - The store's file is read and written with the same JSON (LoginStore).

package agentsandbox.egress

import java.nio.ByteBuffer
import java.nio.charset.{CharacterCodingException, CodingErrorAction, StandardCharsets}
import java.util.Locale

/** A value of a body. */
enum BodyValue:
  /** A string, with where its spelling starts and ends in the body's text: a JSON string with its quotes, or a form
    * value as encoded. */
  case Text(value: String, start: Int, end: Int)

  /** A number, `true`, `false` or `null`, as spelled. */
  case Literal(spelled: String)
  case Items(values: Vector[BodyValue])
  case Members(fields: Vector[(String, BodyValue)])

enum BodyFormat:
  case Json, Form

/** A body that parsed: `text` is the body decoded as UTF-8, and `root` its object, or a form's fields. */
case class ParsedBody(format: BodyFormat, text: String, root: BodyValue.Members):

  /** The root object's member of the name `name`, in any letter case: no object holds two (TokenBody.nameKey). */
  def field(name: String): Option[BodyValue] = TokenBody.member(root, name)

  /** The string that the root's member `name` holds. */
  def text(name: String): Option[String] = field(name).collect { case BodyValue.Text(value, _, _) => value }

  /** The value at `path`, one member name per object. */
  def at(path: Seq[String]): Option[BodyValue] =
    path.foldLeft(Option[BodyValue](root)):
      case (Some(members: BodyValue.Members), name) => TokenBody.member(members, name)
      case _                                       => None

  /** Every member at any depth, as its name and value, the members of objects inside arrays included. */
  def members: Vector[(String, BodyValue)] = TokenBody.membersOf(root)

  /** Every string at any depth. */
  def strings: Vector[BodyValue.Text] = TokenBody.stringsOf(root)

  /** The body's bytes with each string of `replacements` spelled as its new value. Each string is one of this
    * body's, and no two overlap, since strings do not nest. */
  def replaced(replacements: Seq[(BodyValue.Text, String)]): Array[Byte] =
    val spliced = replacements.sortBy((old, _) => -old.start).foldLeft(text): (current, replacement) =>
      val (old, value) = replacement
      val spelled = format match
        case BodyFormat.Json => TokenBody.jsonString(value)
        case BodyFormat.Form => TokenBody.formEncoded(value)
      current.substring(0, old.start) + spelled + current.substring(old.end)
    spliced.getBytes(StandardCharsets.UTF_8)

object TokenBody:

  /** The longest token or revoke request, and the longest response to a write under a checked prefix, that the proxy
    * reads whole. LoginExchange.IssuedMaxBytes bounds the other answers that it reads whole. The largest measured token
    * response is 4,080 bytes, and the largest token request 2,126
    * (ko-agent-egress-proxy/doc/preset/openai-evidence.md). */
  val MaxBytes: Int = 64 * 1024

  /** The most objects and arrays that a body nests. The measured token responses nest two objects. The claims
    * of Codex's ID token, which this reader parses too, nest four objects and arrays, with an entry of `organizations`
    * the innermost (ko-agent-egress-proxy/doc/preset/openai-evidence.md). A bound keeps a hostile body from exhausting
    * the reader's stack. */
  val MaxDepth = 16

  /** The format that a `Content-Type` names: JSON, a `+json` type such as `application/problem+json`, or a form.
    * None for any other type and for no type. */
  def formatOf(contentType: String): Option[BodyFormat] =
    val mediaType = contentType.takeWhile(_ != ';').trim.toLowerCase(Locale.ROOT)
    if mediaType == "application/json" || mediaType.startsWith("application/") && mediaType.endsWith("+json") then
      Some(BodyFormat.Json)
    else if mediaType == "application/x-www-form-urlencoded" then Some(BodyFormat.Form)
    else None

  /**
   * What two names share when a receiver may read them as one: the name in lower case. Go's JSON decoder, which
   * `ant` reads its token responses with, matches a member to a field under Unicode's simple case folding
   * (https://pkg.go.dev/encoding/json#Unmarshal).
   *
   * - That folding also joins letters outside ASCII to ASCII ones, such as the Kelvin sign U+212A to `k` and the
   *   long s U+017F to `s`, and its table grows with each Unicode version. The JDK offers no such folding: of the
   *   1,533 simple foldings of Unicode 18.0, 52 pairs kept two keys under JDK 25's per-character mappings.
   * - So the reader refuses a member's name outside ASCII (parse), and the names that reach this key differ by
   *   ASCII letter case only.
   */
  def nameKey(name: String): String = name.toLowerCase(Locale.ROOT)

  def member(members: BodyValue.Members, name: String): Option[BodyValue] =
    members.fields.collectFirst { case (spelled, value) if nameKey(spelled) == nameKey(name) => value }

  /** Whether a name reads as a token's: `token`, or a name that ends in it, such as `access_token`, `accessToken` or
    * `x-download-token`. `token_type` and `refresh_token_expires_in` do not. */
  def tokenLike(name: String): Boolean = nameKey(name).endsWith("token")

  /** A name as a refusal prints it: its letters, digits and `_.-`, at most 40 characters. Only a name that the
    * catalog or the store's file gave is printed, never a member's name from a body. */
  def shown(name: String): String =
    name.take(40).map(char => if char < 0x80 && (char.isLetterOrDigit || "_.-".contains(char)) then char else '?')

  /**
   * The body, or why the proxy does not read it.
   *
   * - A JSON body is one object, in RFC 8259's grammar and nothing beyond it: no byte order mark, no text after the
   *   object, no unpaired surrogate.
   * - A form is `name=value` pairs joined by `&`, in visible ASCII, with `+` for a space and `%XX` escapes that
   *   decode as UTF-8. A name is letters, digits and `_.-`, which hold every OAuth parameter name (RFC 6749,
   *   appendix A).
   * - A member's name is ASCII, in JSON as in a form, so that two names differ in letter case as every receiver
   *   reads it (nameKey).
   * - No object, and no form, names a member twice, in any letter case, after its escapes are decoded.
   */
  def parse(format: BodyFormat, bytes: Array[Byte], maxBytes: Int = MaxBytes): Either[String, ParsedBody] =
    if bytes.length > maxBytes then Left(s"a body longer than $maxBytes bytes")
    else
      utf8(bytes).flatMap: text =>
        val root =
          try
            Right(format match
              case BodyFormat.Json => JsonReader(text).document()
              case BodyFormat.Form => formFields(text))
          catch case ex: Malformed => Left(ex.problem)
        root.map(ParsedBody(format, text, _))

  private final class Malformed(val problem: String) extends RuntimeException(problem, null, false, false)

  private def utf8(bytes: Array[Byte]): Either[String, String] =
    val decoder = StandardCharsets.UTF_8.newDecoder()
      .onMalformedInput(CodingErrorAction.REPORT)
      .onUnmappableCharacter(CodingErrorAction.REPORT)
    try Right(decoder.decode(ByteBuffer.wrap(bytes)).toString)
    catch case _: CharacterCodingException => Left("a body that is not UTF-8")

  /** The refusal names no member: a response's names are the provider's text, and one could hold a token. */
  private def requireDistinct(names: Vector[String]): Unit =
    val seen = scala.collection.mutable.Set.empty[String]
    names.foreach(name => if !seen.add(nameKey(name)) then throw Malformed("a name twice in one object"))

  /** An ASCII hexadecimal digit. Character.digit by itself also reads the digits of other scripts, such as the
    * fullwidth ones, which no JSON escape and no form escape holds. */
  private def hexDigit(char: Char): Boolean = char < 0x80 && Character.digit(char, 16) >= 0

  private def unpairedSurrogate(text: String): Boolean =
    text.indices.exists: index =>
      val char = text.charAt(index)
      if char.isHighSurrogate then index + 1 >= text.length || !text.charAt(index + 1).isLowSurrogate
      else char.isLowSurrogate && (index == 0 || !text.charAt(index - 1).isHighSurrogate)

  private val JsonNumber = java.util.regex.Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?")

  /** A reader of one JSON text, whose position only its own methods move. */
  private final class JsonReader(text: String):
    private var position = 0

    private def fail(problem: String): Nothing = throw Malformed(s"$problem at offset $position")

    private def skipWhitespace(): Unit =
      while position < text.length && " \t\n\r".contains(text.charAt(position)) do position += 1

    private def expect(char: Char): Unit =
      if position >= text.length || text.charAt(position) != char then fail(s"no '$char'")
      position += 1

    def document(): BodyValue.Members =
      skipWhitespace()
      if position >= text.length || text.charAt(position) != '{' then fail("no JSON object")
      val root = members(depth = 1)
      skipWhitespace()
      if position < text.length then fail("text after the JSON object")
      root

    /** The value at the position. `depth` counts the objects and arrays that a container here would be inside,
      * itself included. */
    private def value(depth: Int): BodyValue =
      skipWhitespace()
      if position >= text.length then fail("no value")
      text.charAt(position) match
        case '{' | '[' if depth > MaxDepth => fail(s"nesting deeper than $MaxDepth")
        case '{'                           => members(depth)
        case '['                           => items(depth)
        case '"' =>
          val start = position
          BodyValue.Text(string(), start, position)
        case _ => literal()

    private def literal(): BodyValue =
      Vector("true", "false", "null").find(text.startsWith(_, position)) match
        case Some(word) =>
          position += word.length
          BodyValue.Literal(word)
        case None =>
          val matcher = JsonNumber.matcher(text).region(position, text.length)
          if !matcher.lookingAt() then fail("no JSON value")
          position = matcher.end
          BodyValue.Literal(matcher.group)

    private def members(depth: Int): BodyValue.Members =
      expect('{')
      skipWhitespace()
      if position < text.length && text.charAt(position) == '}' then
        position += 1
        BodyValue.Members(Vector.empty)
      else
        val fields = Vector.newBuilder[(String, BodyValue)]
        var more = true
        while more do
          skipWhitespace()
          if position >= text.length || text.charAt(position) != '"' then fail("no member name")
          val name = string()
          if name.exists(_ >= 0x80) then fail("a member's name outside ASCII")
          skipWhitespace()
          expect(':')
          fields += name -> value(depth + 1)
          skipWhitespace()
          if position < text.length && text.charAt(position) == ',' then position += 1
          else
            expect('}')
            more = false
        val read = fields.result()
        requireDistinct(read.map(_(0)))
        BodyValue.Members(read)

    private def items(depth: Int): BodyValue.Items =
      expect('[')
      skipWhitespace()
      if position < text.length && text.charAt(position) == ']' then
        position += 1
        BodyValue.Items(Vector.empty)
      else
        val values = Vector.newBuilder[BodyValue]
        var more = true
        while more do
          values += value(depth + 1)
          skipWhitespace()
          if position < text.length && text.charAt(position) == ',' then position += 1
          else
            expect(']')
            more = false
        BodyValue.Items(values.result())

    /** The string at the position, decoded, leaving the position after its closing quote. */
    private def string(): String =
      expect('"')
      val decoded = StringBuilder()
      var open = true
      while open do
        if position >= text.length then fail("an unterminated string")
        val char = text.charAt(position)
        position += 1
        if char == '"' then open = false
        else if char < 0x20 then fail("a control character in a string")
        else if char != '\\' then decoded.append(char)
        else
          if position >= text.length then fail("an unterminated escape")
          val escape = text.charAt(position)
          position += 1
          escape match
            case '"' | '\\' | '/' => decoded.append(escape)
            case 'b'              => decoded.append('\b')
            case 'f'              => decoded.append('\f')
            case 'n'              => decoded.append('\n')
            case 'r'              => decoded.append('\r')
            case 't'              => decoded.append('\t')
            case 'u' =>
              val hex = text.slice(position, position + 4)
              if hex.length < 4 || !hex.forall(hexDigit) then fail("a malformed \\u escape")
              decoded.append(Integer.parseInt(hex, 16).toChar)
              position += 4
            case _ => fail("an unknown escape")
      val result = decoded.toString
      if unpairedSurrogate(result) then fail("an unpaired surrogate in a string")
      result

  /** A form's fields. Each value's span is its encoded spelling, which is empty for a field without `=`. */
  private def formFields(text: String): BodyValue.Members =
    text.indexWhere(char => char < 0x21 || char > 0x7e) match
      case -1     => ()
      case offset => throw Malformed(s"a character outside visible ASCII in a form at offset $offset")
    if text.isEmpty then BodyValue.Members(Vector.empty)
    else
      val pieces = text.split("&", -1).toVector
      val starts = pieces.scanLeft(0)((start, piece) => start + piece.length + 1)
      val fields = pieces.zip(starts).map: (piece, start) =>
        if piece.isEmpty then throw Malformed(s"an empty field in a form at offset $start")
        val nameLength = piece.indexOf('=') match
          case -1    => piece.length
          case index => index
        val valueStart = start + math.min(nameLength + 1, piece.length)
        val name = formDecoded(piece.take(nameLength), start)
        // A JSON object sent under a form's Content-Type would otherwise read as one field of an odd name, while a
        // receiver that ignores the type reads its members.
        if name.isEmpty || !name.forall(char => char < 0x80 && (char.isLetterOrDigit || "_.-".contains(char))) then
          throw Malformed(s"a field's name outside letters, digits and _.- in a form at offset $start")
        name -> BodyValue.Text(formDecoded(piece.drop(nameLength + 1), valueStart), valueStart, start + piece.length)
      requireDistinct(fields.map(_(0)))
      BodyValue.Members(fields)

  /**
   * A form name or value decoded: `+` is a space, and the `%XX` escapes decode as UTF-8. CredentialRewrite's decoder
   * serves a query parameter, keeps a malformed escape and reads no `+`; a form that this reader cannot decode
   * exactly is refused instead.
   */
  private def formDecoded(encoded: String, offset: Int): String =
    val bytes = java.io.ByteArrayOutputStream()
    var index = 0
    while index < encoded.length do
      encoded.charAt(index) match
        case '+' =>
          bytes.write(' ')
          index += 1
        case '%' =>
          val hex = encoded.slice(index + 1, index + 3)
          if hex.length < 2 || !hex.forall(hexDigit) then
            throw Malformed(s"a malformed escape in a form at offset ${offset + index}")
          bytes.write(Integer.parseInt(hex, 16))
          index += 3
        case char =>
          bytes.write(char)
          index += 1
    utf8(bytes.toByteArray).getOrElse(throw Malformed(s"an escape that is not UTF-8 in a form at offset $offset"))

  /** A form name or value decoded, or None for a spelling that this reader refuses in a form. */
  def formValue(encoded: String): Option[String] =
    try Some(formDecoded(encoded, 0))
    catch case _: Malformed => None

  /** A form value encoded: RFC 3986's unreserved characters as they are, and every other byte as `%XX`. */
  def formEncoded(value: String): String = CredentialRewrite.percentEncoded(value)

  /** A JSON string with its quotes. Every character outside printable ASCII is a `\\u` escape, so the spelling is
    * ASCII whatever the value holds. */
  def jsonString(value: String): String =
    val spelled = StringBuilder("\"")
    value.foreach:
      case '"'                              => spelled.append("\\\"")
      case '\\'                             => spelled.append("\\\\")
      case char if char < 0x20 || char > 0x7e => spelled.append(f"\\u${char.toInt}%04x")
      case char                             => spelled.append(char)
    spelled.append('"').toString

  def membersOf(value: BodyValue): Vector[(String, BodyValue)] =
    value match
      case BodyValue.Members(fields) => fields.flatMap((name, member) => (name, member) +: membersOf(member))
      case BodyValue.Items(values)   => values.flatMap(membersOf)
      case _                         => Vector.empty

  def stringsOf(value: BodyValue): Vector[BodyValue.Text] =
    value match
      case text: BodyValue.Text      => Vector(text)
      case BodyValue.Members(fields) => fields.flatMap((_, member) => stringsOf(member))
      case BodyValue.Items(values)   => values.flatMap(stringsOf)
      case BodyValue.Literal(_)      => Vector.empty

  /**
   * A JWT's three parts, as spelled: header, claims and signature. None for a token of another shape. The proxy
   * checks no signature: it reads the claims that the client reads, and replaces the signature
   * (doc/login-brokering-internals.md, "A brokered login's placeholders").
   */
  def jwtParts(token: String): Option[(String, String, String)] =
    token.split("\\.", -1) match
      case Array(header, claims, signature) if header.nonEmpty && claims.nonEmpty && signature.nonEmpty =>
        Some((header, claims, signature))
      case _ => None

  /** A JWT's claims, or why the proxy does not read them. */
  def jwtClaims(token: String): Either[String, ParsedBody] =
    jwtParts(token).toRight("a token that is not a JWT").flatMap: (_, claims, _) =>
      val decoded =
        try Right(java.util.Base64.getUrlDecoder.decode(claims))
        catch case _: IllegalArgumentException => Left("a JWT whose claims are not base64url")
      decoded.flatMap(parse(BodyFormat.Json, _)).left.map(problem => s"a JWT's claims: $problem")
