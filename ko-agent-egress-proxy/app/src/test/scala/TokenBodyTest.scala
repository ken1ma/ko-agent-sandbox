package agentsandbox.egress

import java.nio.charset.StandardCharsets.UTF_8

class TokenBodyTest extends munit.FunSuite:

  private def json(text: String) = TokenBody.parse(BodyFormat.Json, text.getBytes(UTF_8))
  private def form(text: String) = TokenBody.parse(BodyFormat.Form, text.getBytes(UTF_8))

  private def problem(parsed: Either[String, ParsedBody]): String =
    parsed.fold(identity, body => fail(s"parsed: ${body.root}"))

  test("a Content-Type names JSON, a +json type or a form, in any letter case and with parameters"):
    assertEquals(TokenBody.formatOf("application/json"), Some(BodyFormat.Json))
    assertEquals(TokenBody.formatOf("Application/JSON; charset=utf-8"), Some(BodyFormat.Json))
    assertEquals(TokenBody.formatOf("application/problem+json"), Some(BodyFormat.Json))
    assertEquals(TokenBody.formatOf("application/x-www-form-urlencoded;charset=UTF-8"), Some(BodyFormat.Form))
    Vector("", "text/html", "text/json", "application/jsonp", "multipart/form-data").foreach: other =>
      assertEquals(TokenBody.formatOf(other), None, other)

  test("a JSON body gives its members at any depth, with escapes decoded"):
    val body = json(
      """ {"access_token":"ab\/c","expires_in":28800,"account":{"uuid":"u","tags":[{"id":"t"},null,true]}} """,
    ).toOption.get
    assertEquals(body.text("access_token"), Some("ab/c"))
    assertEquals(body.field("expires_in"), Some(BodyValue.Literal("28800")))
    assertEquals(body.at(Vector("account", "uuid")).collect { case BodyValue.Text(value, _, _) => value }, Some("u"))
    assertEquals(body.at(Vector("account", "missing")), None)
    assertEquals(body.at(Vector("access_token", "deeper")), None)
    assertEquals(body.members.map(_(0)), Vector("access_token", "expires_in", "account", "uuid", "tags", "id"))
    assertEquals(body.strings.map(_.value), Vector("ab/c", "u", "t"))

  test("a form gives its fields, with + and escapes decoded"):
    val body = form("grant_type=refresh_token&refresh%5Ftoken=a+b%2Bc%C3%A9&empty=&bare").toOption.get
    assertEquals(body.text("grant_type"), Some("refresh_token"))
    assertEquals(body.text("refresh_token"), Some("a b+cé"))
    assertEquals(body.text("empty"), Some(""))
    assertEquals(body.text("bare"), Some(""))
    assertEquals(form("").toOption.get.root.fields, Vector.empty)

  test("a name twice in one object is refused, in any letter case and under any spelling"):
    Vector(
      """{"grant_type":"a","grant_type":"a"}""",
      """{"access_token":"a","access_token":"b"}""",
      """{"access_token":"a","Access_Token":"b"}""",
      """{"account":{"uuid":"a","uuid":"b"}}""",
      """{"list":[{"id":"a","ID":"b"}]}""",
    ).foreach(text => assert(problem(json(text)).contains("twice in one object"), text))
    Vector("client_id=a&client_id=a", "client_id=a&client%5Fid=b", "client_id=a&CLIENT_ID=b").foreach: text =>
      assert(problem(form(text)).contains("twice in one object"), text)
    // Go's decoder folds letters outside ASCII into ASCII ones, such as the long s U+017F and the Kelvin sign
    // U+212A, and the two sharp s into each other. A member's name outside ASCII is refused, so none repeats.
    Vector(
      """{"access_token":"a","acce\u017fs_token":"b"}""",
      "{\"access_token\":\"a\",\"acceſs_token\":\"b\"}",
      "{\"id_token\":\"a\",\"id_to\u212aen\":\"b\"}",
      "{\"straße\":\"a\",\"STRA\u1e9eE\":\"b\"}",
      "{\"account\":{\"é\":\"a\"}}",
    ).foreach(text => assert(problem(json(text)).contains("a member's name outside ASCII"), text))
    assert(json("{\"name\":\"Stra\u00dfe é\"}").isRight)
    // A refusal repeats no name: a response's names are the provider's text.
    assert(!problem(json("""{"secret-value":"a","secret-value":"b"}""")).contains("secret"))
    // Many names cost one pass.
    val many = (1 to 5000).map(index => s"n$index=").mkString("&")
    assertEquals(form(many).toOption.get.root.fields.size, 5000)
    assert(problem(form(s"$many&N1=")).contains("twice in one object"))
    // The same name in two objects is no repeat.
    assert(json("""{"organization":{"uuid":"a"},"account":{"uuid":"b"},"list":[{"id":"a"},{"id":"b"}]}""").isRight)

  test("a JSON body outside RFC 8259's grammar is refused"):
    Vector(
      "" -> "no JSON object",
      "[]" -> "no JSON object",
      "\"text\"" -> "no JSON object",
      "﻿{}" -> "no JSON object",
      "{} x" -> "text after the JSON object",
      "{}{}" -> "text after the JSON object",
      """{"a":01}""" -> "no '}'",
      """{"a":+1}""" -> "no JSON value",
      """{"a":NaN}""" -> "no JSON value",
      """{"a":'b'}""" -> "no JSON value",
      """{a:1}""" -> "no member name",
      """{"a":1,}""" -> "no member name",
      """{"a":[1,]}""" -> "no JSON value",
      """{"a":"b""" -> "an unterminated string",
      "{\"a\":\"b\nc\"}" -> "a control character in a string",
      """{"a":"\x"}""" -> "an unknown escape",
      """{"a":"\u12"}""" -> "a malformed \\u escape",
      // Digits of another script are no hexadecimal digits of an escape.
      "{\"a\":\"\\u\uff10\uff10\uff14\uff11\"}" -> "a malformed \\u escape",
      """{"a":"\ud800"}""" -> "an unpaired surrogate",
      """{"a":"\udc00\ud800"}""" -> "an unpaired surrogate",
    ).foreach((text, expected) => assert(problem(json(text)).contains(expected), s"$text: ${problem(json(text))}"))
    assert(json("""{"a":"😀","b":-1.5e+3,"c":[],"d":{}}""").isRight)
    assert(problem(TokenBody.parse(BodyFormat.Json, Array[Byte]('{', '"', 0xff.toByte, '"', ':', '1', '}')))
      .contains("not UTF-8"))

  test("a body that is nested deeper than its bound or longer than its bound is refused"):
    def nested(depth: Int) = "{\"a\":" * depth + "1" + "}" * depth
    assert(json(nested(TokenBody.MaxDepth)).isRight)
    assert(problem(json(nested(TokenBody.MaxDepth + 1))).contains("nesting deeper"))
    val padding = " " * (TokenBody.MaxBytes - 2)
    assert(json(s"{$padding}").isRight)
    assert(problem(json(s"{$padding }")).contains("longer than"))

  test("a form outside its grammar is refused"):
    Vector(
      "a=1&&b=2" -> "an empty field",
      "a=1&" -> "an empty field",
      "a=b c" -> "outside visible ASCII",
      "a=é" -> "outside visible ASCII",
      "a=%4" -> "a malformed escape",
      "a=%zz" -> "a malformed escape",
      "a=%ff" -> "not UTF-8",
      "=a" -> "a field's name outside",
      "a%20b=c" -> "a field's name outside",
      """{"grant_type":"refresh_token"}""" -> "a field's name outside",
    ).foreach((text, expected) => assert(problem(form(text)).contains(expected), s"$text: ${problem(form(text))}"))

  test("a replacement changes its string's spelling and no other byte"):
    val text = """{ "refresh_token" : "PLACEHOLDER", "note":"keeps A its spelling","n":1.0 }"""
    val body = json(text).toOption.get
    val token = body.field("refresh_token").collect { case text: BodyValue.Text => text }.get
    assertEquals(
      String(body.replaced(Vector(token -> "re\"al\\é")), UTF_8),
      text.replace("\"PLACEHOLDER\"", "\"re\\\"al\\\\\\u00e9\""),
    )
    assertEquals(String(body.replaced(Vector.empty), UTF_8), text)

    val sent = "grant_type=refresh_token&refresh_token=PLACE%2DHOLDER&client_id=c&last="
    val fields = form(sent).toOption.get
    def field(name: String) = fields.field(name).collect { case text: BodyValue.Text => text }.get
    assertEquals(
      String(fields.replaced(Vector(field("last") -> "z", field("refresh_token") -> "a b&c=d")), UTF_8),
      "grant_type=refresh_token&refresh_token=a%20b%26c%3Dd&client_id=c&last=z",
    )

  test("a name reads as a token's when it ends in token, in any letter case"):
    Vector("token", "access_token", "id_token", "accessToken", "X-Download-Token", "TOKEN").foreach: name =>
      assert(TokenBody.tokenLike(name), name)
    Vector("token_type", "token_uuid", "refresh_token_expires_in", "tokens", "scope").foreach: name =>
      assert(!TokenBody.tokenLike(name), name)

  test("a refusal prints a name without the sender's other characters"):
    assertEquals(TokenBody.shown("a\nb cé" + "x" * 50), "a?b?c?" + "x" * 34)

  test("a JWT gives its parts and claims, without a check of its signature"):
    def encoded(text: String) = java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(text.getBytes(UTF_8))
    val token = s"${encoded("""{"alg":"RS256"}""")}.${encoded("""{"sub":"u","exp":1}""")}.c2ln"
    assertEquals(TokenBody.jwtParts(token).map(_(2)), Some("c2ln"))
    assertEquals(TokenBody.jwtClaims(token).toOption.get.text("sub"), Some("u"))
    Vector("opaque", "a.b", "a.b.c.d", "a..c", ".b.c").foreach(other => assertEquals(TokenBody.jwtParts(other), None))
    assert(TokenBody.jwtClaims("a.!.c").left.toOption.get.contains("not base64url"))
    assert(TokenBody.jwtClaims(s"a.${encoded("[]")}.c").left.toOption.get.contains("no JSON object"))
