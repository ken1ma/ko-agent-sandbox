// What the proxy tells a refused or failed connection, and the typed reasons that the handlers sort by. This file
// holds the exception for each stage and RefusalAdvice's table of next steps.

package agentsandbox.egress

import java.io.IOException
import java.net.SocketException
import java.nio.charset.StandardCharsets

case class BadRequest(message: String) extends RuntimeException(message)

/** A connection that closed after zero bytes. Pooled clients routinely close this way after the ruleset allowed
  * the connection. The proxy logs such a close as `error`, since the ruleset refused nothing (SECURITY.md, "The
  * audit line grammar"). */
case class ClosedWithoutRequest() extends RuntimeException("closed without sending a request")

/** A response-body framing or I/O failure after the proxy forwarded the response head. A message that starts with
  * `client: ` is a failed write to the client; any other is the origin's. Unlike an IOException, this failure
  * requires an abortive close of the client: a 502 would appear inside the response body, and a clean TLS shutdown
  * would make a close-delimited body appear complete. */
case class TruncatedResponse(message: String) extends RuntimeException(message)

/** A read from or a write to the client of an inspected request that failed before the response body: the request
  * body ended early, broke or stalled, or the client reset before a response head reached it. The JDK gives a
  * reset the same messages on either leg (`Connection reset`, `Connection reset by peer`), so only this type tells the
  * log which peer failed. */
case class ClientFailure(message: String) extends RuntimeException(message)

/** A refusal that the ruleset made. The refused party receives the refusal as a 403 body of two lines
  * (Refusals.refusalBody).
  *
  * - `message` is the audit line's `<why>`, and `advice` is RefusalAdvice's next step. Both are required, so no
  *   refusal site can ship without its step.
  * - `proxyError` is the response's RFC 9209 proxy error type (Refusals.proxyStatus). The type is the ruleset's
  *   refusal unless the site has a more specific registered type.
  * - `upgradeRequired` sends the same refusal as a 426, for the one handshake that RulesetHelper.answersUpgradeRequired
  *   names. */
case class Refusal(
  message: String,
  advice: String,
  proxyError: String = "http_request_denied",
  upgradeRequired: Boolean = false,
) extends RuntimeException(message)

/** Where the user changes the rules that a proxy enforces, which decides the steps of RefusalAdvice that name an option
  * or a rule file. */
enum RuleSettings:
  /** A session's proxy. `clearsDefaults` says whether a `deny defaults` line of the workspace's rule file is in
    * force. */
  case Session(profile: String, selectedPresets: Vector[String], clearsDefaults: Boolean)

  /** A host command's proxy, whose hosts come from the program's own `ruleFile`. `perCommand` says whether each
    * command starts a proxy of its own. */
  case HostCommand(ruleFile: String, perCommand: Boolean)

/**
 * The next step that each refusal gives the agent reading the 403 body inside the sandbox. The step is one the
 * agent can take there, or the one instruction to pass to the user.
 *
 * - A step never suggests a way around the ruleset, and never names a host that this session's ruleset does not
 *   allow, except the request's own (hostNotAllowed). forRefusedPost checks before naming a host.
 * - A host command's proxy sends these bodies too (doc/run-on-host-internals.md, "The command's egress proxy"). So a
 *   step that is the user's says "outside the sandbox": a refused host command already runs on the host.
 * - A step holds fixed text, what the request itself named, the proxy's RuleSettings (hostNotAllowed,
 *   webSocketNotGranted, auditLog) and the paths of the host's rules (pathOutside). The reason above the step can also
 *   quote a deny line of the rule file. So a body carries no other workspace data and no credential. An allowed
 *   login's refusals also show the launch's accounts and the login's (loginOtherAccount, loginToOtherAccount),
 *   which no audit line has.
 * - This object is the whole table, with one member per refusal. The audit line keeps only the short reason.
 */
object RefusalAdvice:
  /** The step depends on whose rules refuse the host, and why.
    *
    * - A host command's proxy reads neither the session's profile nor its rule file, so the step names the program's
    *   rule file.
    * - A host that only unselected presets' rules name needs one of those presets. The rule file's `allow preset`
    *   line counts only under deny-unless-allowed. There, a leading `deny defaults` also clears the selected presets'
    *   rules, so only the line helps. The step under deny-all names deny-unless-selected, where a file's
    *   `deny defaults` clears nothing.
    * - The rule file's allow lines count only under deny-unless-allowed (resolveRuleset). So under deny-all or
    *   deny-unless-selected, the step is a relaunch, named as necessary and never as sufficient. This session's
    *   resolution says nothing about what that profile would apply from the workspace's file, a denial of this
    *   very host included.
    * - Under the default profile, a defaults host that a selected preset or the catalog names reaches this refusal
    *   only through `deny defaults`, so the step names `deny defaults`. A host that a deny line emptied is refused as
    *   denied instead, and that refusal names the line. */
  def hostNotAllowed(host: String, rules: RuleSettings): String =
    val line = s"'${RulesetHelper.hostReadLine(host)}'"
    rules match
      case RuleSettings.HostCommand(ruleFile, _) =>
        s"Not in this host command's egress rules. Ask the user to add $line in $ruleFile on the host, " +
          "then relaunch."
      case RuleSettings.Session(profile, selected, clearsDefaults) =>
        val default = RulesetHelper.DefaultProfile
        val defaults = RulesetHelper.DefaultHosts.contains(host)
        val ruleFile = RulesetHelper.WorkspaceRuleFile
        val addition = s"$line in $ruleFile"
        val presets = RulesetHelper.presetsAlone(host)
        if presets.nonEmpty && !presets.exists(selected.contains) then
          val names = presets.mkString(" or ")
          val options = presets.map(name => s"--egress-preset=$name").mkString(" or ")
          val lines = presets.map(name => s"'allow preset $name'").mkString(" or ")
          if profile == RulesetHelper.DenyAll then
            s"This session's egress profile, $profile, allows no host. Ask the user; a relaunch under " +
              s"${RulesetHelper.DenyUnlessSelected} with $options can allow it."
          else if clearsDefaults then
            s"Only the $names preset's rules allow it, and this workspace's rule file starts with a `deny defaults` " +
              s"line, which overrides --egress-preset. Ask the user to add $lines to $ruleFile on the host, " +
              "then relaunch."
          else
            s"Only the $names preset's rules allow it, and this launch does not select it. Ask the user to " +
              s"relaunch with $options" +
              (if profile == default then s", or to add $lines to $ruleFile on the host and relaunch." else ".")
        else if profile == default then
          if defaults then
            "This workspace's rule file starts with a `deny defaults` line, and no later line allows it. Ask the " +
              "user; do not look for another route."
          else s"Not in this session's egress rules. Ask the user to add $addition on the host, then relaunch."
        else
          s"This session's egress profile, $profile, allows no workspace hosts. Ask the user; a relaunch under " +
            (if defaults then s"$default can allow it." else s"$default with $addition can allow it.")

  // The body's first line already names the deny line (`host denied (<line>)`). A `**.domain` pattern repeated here
  // would name a host that the ruleset does not allow.
  val hostDenied = "Denied by this workspace's rules. Ask the user; do not look for another route."

  val port = "Only port 443 is reachable."

  /** The step names the directory, not the file, since a host command's proxy log has its session's name. Several
    * launches' commands can use one sbt or mill proxy (RunnerRuntimes.attached). Unless the launch that started the
    * proxy ends, a relaunch of another one uses the same proxy again. */
  def auditLog(rules: RuleSettings): String =
    val step = rules match
      case RuleSettings.HostCommand(_, false) =>
        "the directory on the `log dir` line of the launch that started the proxy, which can be another launch on " +
          "this workspace; make the log writable again, end that launch, then launch again."
      case RuleSettings.HostCommand(_, true) =>
        "the directory on the launch's `log dir` line; make it writable again, then run the command again."
      case RuleSettings.Session(_, _, _) =>
        "the directory on the launch's `log dir` line; make it writable again, then relaunch."
    s"This proxy serves no further connection. Tell the user: this proxy's audit log is in $step"

  val ipLiteral = "Connect by hostname; addresses are refused."

  val nonPublicAddress = "This name resolves to an address the sandbox never reaches. Ask the user."

  val gitPush = "Push is refused in the sandbox. Leave the commits; the user pushes outside the sandbox."

  val gitFetch = "Clone and fetch are refused here: no git-fetch grant. Ask the user; do not look for another route."

  val noRead = "No read grant covers this path. Ask the user; do not look for another route."

  val graphql = "This GraphQL POST is refused. Read through the REST API."

  /** Where GitHub serves LFS file contents read-only, one URL per file (SECURITY.md, "Reading without being able
    * to write"). Advice names this host only while the ruleset allows the host. */
  val LfsContentHost = "media.githubusercontent.com"

  val lfsBatchGithub =
    s"LFS batch is refused. Read one file from https://$LfsContentHost/media/<owner>/<repo>/<ref>/<path>."

  val lfsBatch = "LFS batch is refused. Ask the user to fetch the content outside the sandbox."

  val methodNotGranted =
    "This HTTP method is not granted here. Ask the user to run the command themselves, outside the sandbox."

  val bodyFramingHeader = "GET and HEAD must omit Content-Length and Transfer-Encoding here. Remove those headers."

  val upgrade = "Only a WebSocket GET can upgrade, at a path a line grants. Use a plain request."

  /** The line gives the whole refused path, so the user reads the one path it opens. A host command's rule file
    * accepts no such line, and a session reads it only under deny-unless-allowed. */
  def webSocketNotGranted(host: String, path: String, rules: RuleSettings): String =
    val line = s"'${RulesetHelper.allowLine(host, path, RulesetHelper.Grant.WebSocket)}'"
    rules match
      case RuleSettings.HostCommand(_, _) =>
        "A host command's rules cannot grant a WebSocket. Use a plain request, or ask the user to run the command " +
          "themselves, outside the sandbox."
      case RuleSettings.Session(RulesetHelper.DefaultProfile, _, _) =>
        s"No line grants a WebSocket here. Use a plain request; if the work needs this WebSocket, ask the user to " +
          s"add $line to ${RulesetHelper.WorkspaceRuleFile} and relaunch."
      case RuleSettings.Session(profile, _, _) =>
        s"This session's egress profile, $profile, reads no allow line. Use a plain request; if the work needs this " +
          s"WebSocket, ask the user; a relaunch under ${RulesetHelper.DefaultProfile} with $line in " +
          s"${RulesetHelper.WorkspaceRuleFile} can allow it."

  val credentialForeign =
    "This host is credential-locked: send one credential, from the variable that the sandbox sets for the launch's " +
      "--egress-preset-cred or --egress-cred, or the token of a login to an account that --egress-login allows. " +
      "For another key, ask the user to relaunch with " +
      "--egress-cred=<name>@<host>, adding :<header> for a key in another header than Authorization."

  val credentialMissing =
    "This host is credential-locked: a write here carries the credential from the variable that the sandbox sets " +
      "for the launch's --egress-preset-cred or --egress-cred, or the token of a login to an account that " +
      "--egress-login allows. Send it."

  /** The step names the option with a placeholder in the account's place (LoginSelection.allowingOption). */
  def loginNotAllowed(login: Login): String =
    s"This launch allows no ${login.name} account. Ask the user to log in once in a launch with " +
      s"${LoginSelection.AnyOption}, which offers to allow the account in later launches, or to " +
      "relaunch" + LoginSelection.allowingOption(login).fold(".")(option => s" with $option.")

  /** After the launch's one login under --accept-any-login, whether the proxy still holds it or its client revoked
    * it. */
  val loginHeldOnce =
    s"A launch with ${LoginSelection.AnyOption} accepts one login, and this launch has already accepted it. Ask the " +
      s"user to end the session and relaunch with ${LoginSelection.AnyOption} for another login."

  val loginHeld =
    s"The proxy holds this login until the user confirms its account, which the launcher asks for once the session " +
      "ends. Until then it refuses every write with the login. Ask the user to end the session."

  /** How many characters of an account's name a refusal shows, since a login's response chooses the name: the
    * longest email address, whose path of at most 256 octets includes two angle brackets (RFC 5321, section
    * 4.5.3.1.3). So two addresses that differ read differently. */
  private val ShownAccountChars = 254

  /** An account's name in a refusal: a JSON string, so it stays in the body's one line. */
  private def shownAccount(name: String): String =
    TokenBody.jsonString(if name.length <= ShownAccountChars then name else name.take(ShownAccountChars) + "...")

  /** `value` by `label`, which is named only where `allowed` compares several: a user ID can look like an address. */
  private def shownBy(allowed: Vector[AllowedAccount], label: AccountLabel, value: String): String =
    (if allowed.forall(_.label == label) then "" else s"${label.spelled}=") + shownAccount(value)

  /** The account by each label that `allowed` compares. */
  private def shownAccount(allowed: Vector[AllowedAccount], account: StoredAccount): String =
    allowed.map(_.label).distinct.map: label =>
      label.of(account.email, account.user).fold(s"an account without ${label.missing}")(shownBy(allowed, label, _))
    .mkString(", ")

  private def shownAllowed(allowed: Vector[AllowedAccount]): String =
    allowed.map(account => shownBy(allowed, account.label, account.value)).mkString(" or ")

  private def allowingOption(login: String, allowed: Vector[AllowedAccount]): String =
    s"${LoginSelection.OptionName} $login:${allowed.map(_.label.form).distinct.mkString("|")}"

  def loginOtherAccount(login: String, allowed: Vector[AllowedAccount], held: StoredAccount): String =
    s"The volume's $login login is ${shownAccount(allowed, held)}, and this launch allows " +
      s"${shownAllowed(allowed)}. Log in to an allowed account, or ask the user to relaunch with " +
      s"${allowingOption(login, allowed)}."

  def loginToOtherAccount(login: String, allowed: Vector[AllowedAccount], loggedIn: StoredAccount): String =
    s"The new $login login is to ${shownAccount(allowed, loggedIn)}, and this launch allows " +
      s"${shownAllowed(allowed)}. The proxy stored nothing. Log in to an allowed account, or ask the user " +
      s"to relaunch with ${allowingOption(login, allowed)}."

  val loginBody =
    "A request to this endpoint is one JSON object or one form that names each field once, in any letter case. " +
      "Send it as the login's client does."

  val loginClient =
    "A token request here names one client ID: in the body's client_id, or as the user of one Basic Authorization " +
      "header. A login's code exchange without a client ID is refused. Send the request as the login's client does."

  val loginGrant =
    "The proxy brokers only this client's logins and refreshes, and forwards no other grant of it. Log in " +
      "or refresh as the client does."

  val loginAgain =
    "The refresh token is not this volume's brokered login: the client holds credentials from before brokering, " +
      "or of a login that a later one or a logout replaced. Log in again with the client."

  val loginRoute =
    "This request answers with a new credential, which would reach the sandbox outside the brokered login, so " +
      "the proxy refuses it whatever credential it carries. Tell the user which feature needs it."

  val loginRouteUnderLogin =
    "This request answers with a new credential, which would reach the sandbox outside the brokered login, so " +
      "the proxy refuses it with that login's token. Tell the user which feature needs it: the proxy forwards it " +
      "with an API key of the user's own."

  val loginIssue =
    "The proxy stores the token from this request's answer in the volume's brokered login, so the request needs that " +
      "login's current placeholder, and no other credential. Log in with the client, then start the feature again."

  def loginIssuedFull(login: String): String =
    "The volume's store has no room for another token. Log in again with the client, which drops the tokens issued " +
      s"under the $login login, or ask the user to run ${AgentEgressProxy.ResetLoginFlag}=$login on the host."

  val loginResponse =
    "The proxy reads the whole of an answer that can hold a login's token, and forwards only an answer that its " +
      "login catalog describes. The provider has acted on the request, so do not send it again: tell the user, with " +
      "the line above. A login starts over."

  val originForm = "Send the path, not the absolute URL."

  val hostHeader = "The Host header must name the host the tunnel was opened to."

  /** The agent instructions state the same RulePath checks in shorter words (LaunchMessages.appendedSection, "Egress");
    * a change to RulePath changes both texts. */
  val ambiguousPath =
    "Spell the path in printable ASCII without dot segments, backslashes, semicolons, # or empty segments. " +
      "Percent-encode only non-ASCII text and spaces, and nothing at all in a POST, PUT, PATCH or DELETE."

  /** The paths are the ruleset's own words for this host, so showing them reveals nothing new. */
  def pathOutside(paths: Set[String]): String =
    s"This host is allowed under ${paths.toVector.sorted.mkString(" and ")} only. " +
      "Ask the user; do not look for another route."

  /** The ClientHello stage comes after the 200, so this step reaches no client; the agent instructions say which
    * connections are closed (AGENTS-SANDBOX.md, "Network"). The step exists all the same, because the constructor
    * requires one. */
  val clientHello = "Send SNI naming the CONNECT host, without Encrypted ClientHello."

  /**
   * The step of a refusal that the requester answers by changing the request, else None. This method serves a
   * reader of the audit log who has the line's `<why>` and no 403 body: the run-on-host supervisor, reporting for a
   * program that printed none.
   * The match uses the reasons that authorizeInspectedRequest and RulePath throw with; the refusal table's test
   * checks that the two match.
   */
  def requestStep(reason: String): Option[String] =
    if reason == "only origin-form request targets are allowed" then Some(originForm)
    else if reason == "HTTP Upgrade is not allowed" then Some(upgrade)
    else if reason.startsWith("Host header ") then Some(hostHeader)
    else if reason == "request body framing header" then Some(bodyFramingHeader)
    else if reason.endsWith(" in the path") then Some(ambiguousPath)
    else None

  /** Whether `reason` is a refusal for want of a grant, which no change to the request answers. */
  def grantRefused(reason: String): Boolean =
    reason.endsWith(" not granted") || reason == "path under no line" || reason.endsWith(" ref discovery")

  /** Chosen by the path that the request named, which this proxy parsed and never read from a body. For the two POSTs
    * that also serve reads, the step gives another way to read: GraphQL (`/graphql` on GitHub, `/api/graphql` on
    * GitLab) and the LFS batch endpoint. */
  def forRefusedPost(host: String, path: String, allowed: String => Boolean): String =
    if path.endsWith("/graphql") then graphql
    else if path.endsWith("/info/lfs/objects/batch") then
      if host == "github.com" && allowed(LfsContentHost) then lfsBatchGithub else lfsBatch
    else methodNotGranted

case class BadTls(message: String) extends RuntimeException(message)

/**
 * A response to a checked request that the proxy read whole and does not forward (doc/design.md, "Proxy-Status on
 * the proxy's own responses"). The client receives a `502` in its place: a `403` reads as a rejected credential, and
 * the provider has already acted on the request. `proxyError` is the RFC 9209 type, which has none for a response
 * refused by policy, and `advice` is the body's next step.
 */
case class ResponseRefused(
  message: String,
  proxyError: String = "http_protocol_error",
  advice: String = RefusalAdvice.loginResponse,
) extends RuntimeException(message)

/** A read or a write of the persistent volume's store that failed. The message names the store's path, so it goes only
  * to the log. */
case class StoreFailure(message: String) extends RuntimeException(message)

object Refusals:

  /** The refusal's body: the audit line's tail, and under the tail the next step when the refusal is the ruleset's
    * (Refusal.advice). Each part takes one line, so a client that prints the body also prints the step. curl prints the
    * body as it is, and git prints the body as `remote:` lines, since the type is text/plain. */
  def refusalBody(detail: String, advice: Option[String]): Array[Byte] =
    (s"ko-agent-egress-proxy: $detail\n" + advice.map(_ + "\n").getOrElse(""))
      .getBytes(StandardCharsets.UTF_8)

  /** This proxy's member of the Proxy-Status field. */
  val ProxyStatusMember = "ko-agent-egress-proxy"

  /**
   * RFC 9209's response field, on every response that this proxy generates itself except a CONNECT's `200`, and on none
   * that it relays.
   *
   * - `error` is the registered proxy error type, which also tells a client that the origin did not send this
   *   response. `details` is the audit line's `<why>`, without the `id=`, `origin:` or `client:` before it. A `500`
   *   names only the exception's class, and a `503` has no `details`.
   * - The status goes in a header, because clients that discard a failed CONNECT's body still show its header
   *   section (`curl -v`). The run-on-host supervisor reads the header too (RunOnHostProxy.unwritableProxyLog).
   * - A Structured Fields String holds only printable ASCII, so any other character is sent as `?`.
   */
  def proxyStatus(proxyError: String, detail: Option[String]): String =
    val details = detail.map: text =>
      val printable = text.map(char => if char >= ' ' && char <= '~' then char else '?')
      "; details=\"" + printable.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    s"$ProxyStatusMember; error=$proxyError${details.getOrElse("")}"

  /** The `details` of a Proxy-Status line proxyStatus wrote, unescaped, or None for any other line. */
  def proxyStatusDetails(line: String): Option[String] =
    line match
      case ProxyStatusDetails(details) => Some(details.replaceAll(raw"\\(.)", "$1"))
      case _                           => None

  private val ProxyStatusDetails = raw"""(?i)Proxy-Status:.*; details="((?:[^"\\]|\\.)*)".*""".r

  /** The RFC 9209 proxy error type of a failure on the origin leg of an inspected connection,
    * after the origin's address accepted the connection. */
  def originProxyError(ex: IOException): String =
    def certificate(cause: Throwable): Boolean =
      cause != null && (cause.isInstanceOf[java.security.cert.CertificateException] || certificate(cause.getCause))
    ex match
      case _: javax.net.ssl.SSLException if certificate(ex) => "tls_certificate_error"
      case _: javax.net.ssl.SSLException                    => "tls_protocol_error"
      case _: java.net.SocketTimeoutException               => "http_response_timeout"
      case _: SocketException                               => "connection_terminated"
      case _                                                => "http_protocol_error"

  /** Starts the reason of every refusal after a failed log write; the run-on-host supervisor looks for it. */
  val AuditLogUnwritable = "audit log cannot be written"

  def auditLogFailure(ex: IOException): String = s"$AuditLogUnwritable: ${ex.getMessage}"
