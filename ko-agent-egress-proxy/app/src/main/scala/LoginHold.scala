// The login that an --accept-any-login launch has received and the user has not confirmed yet, called the held login
// (doc/login-brokering-internals.md, "Brokered agent logins"). Only this process's memory contains it, so it is gone
// when the proxy ends.

package agentsandbox.egress

/** The one login that the launch can hold. The state is `Closed` once that login was revoked, stored or discarded, and
  * the launch then accepts no other login. */
enum HoldState:
  case Open
  case Held(name: String, login: StoredLogin)
  case Closed

final class LoginHold:
  private var state: HoldState = HoldState.Open

  /** Changes the state, one change at a time. A `change` that throws leaves the state as it is. */
  def update[A](change: HoldState => (HoldState, A)): A = synchronized:
    val (after, result) = change(state)
    state = after
    result

  def current: HoldState = update(state => (state, state))
