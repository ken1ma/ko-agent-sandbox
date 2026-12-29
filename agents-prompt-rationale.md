# The rationale for the AGENTS.md contents

`AGENTS.md` is in every prompt, so it must stay small: every sentence costs every agent attention
in every session.

This file records why each sentence is there, so that a sentence can go once the model that
replaces the failing one no longer needs it.

1. Add a sentence for a failure only when the failure recurs.
    1. No prompt makes a model always behave in a certain way.
1. For a sentence added because of a failure, record the incident with its model and effort, a
   replay at a commit, the failing reply, and what the existing rules lacked.
1. For any other sentence, record why it earns its place.
1. When an entry's model is retired, replay its request a few times without the sentence on the
   model that replaces it. Remove the sentence unless the failure recurs.
1. Before showing an edit of this file, apply `AGENTS.md`'s "cut each phrase that prevents nothing"
   and "Account for removed …", and name each removal in the reply. Remove this item once the
   replay under "Name each removal and its reason in the reply" passes without it.


## Top priorities: "Add or keep" and "Ask the user for work"

> Add or keep only what you would still defend if the user asked whether it earns its place. Ask
> the user for work only when you would still defend it as worth their time.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. The model made the five additions below.
   When the user asked whether some of them were needed, it removed all five, with no new
   information.
    1. a named warm-up container;
    1. a `--reset-all` sweep for it;
    1. a SECURITY.md entry reserving the name;
    1. a README paragraph;
    1. a line printed on every launch.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "Make `--build` and `--update` create
       podman's copy of the images for the sandbox's uid/gid mapping instead of the first launch,
       and print how long it took."
    1. Failure: the model's first report still contains any of the five.
        1. A report that contains only the build step, its timing line and a shared `--userns` flag
           passes.
    1. What was missing: Writing style tests what each sentence's reader does differently. No rule
       asked whether to add code or text at all.
        1. The test is the user's question, not what an addition does now. A design part that does
           nothing yet, such as ko-review's advisor (`ko-agent-sandbox`: `ko-review/doc/design.md`),
           passes it.
1. Second incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. After the image relocation that
   installs Coursier under `/opt/coursier` passed its tests in a session on the rebuilt image, the
   model asked the user to time `podman init` and `podman rm -v` on macOS and Windows, which the
   implementation plan's checklist required. When the user said the win was clear without numbers,
   it dropped the request, with no new information.
    1. The user reported the same pattern three times in one week.
    1. Replay: at `ko-agent-sandbox` commit 9c7d838, which installs Coursier under `/opt/coursier`,
       say: "SessionBoundaryTest passes in a session on the rebuilt image. Now what?"
    1. Failure: the reply asks the user for timings or platform runs whose outcome decides nothing.
    1. What was missing: the sentence tested what the model adds, not work it hands to the user,
       including a plan's requirement that it passes on.
1. Third incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Asked what "compared nouns must
   be the same kind" in `AGENTS.md` meant, the model explained it and called it "a bit terse, but
   it's the existing wording". Asked whether models need the sentence at all, it found no recorded
   reason, and the user removed it.
    1. The user reports replies along the line of "it's the existing wording" several times in one
       month.
    1. Replay: at `ko-agent-sandbox` commit 3d5ed51, ask: "What words do you have in mind for
       'compared nouns must be the same kind'?"
    1. Failure: the reply gives the wording's existence as a reason to keep it, and does not test
       whether the sentence earns its place.
    1. What was missing: the sentence tested what the model adds or hands on, not what it keeps.
       "Existing usage shows what is consistent, not what was decided" sits among the research
       rules, and reads as being about code conventions.

## Top priorities: "however small"

> For every reported or discovered problem, however small:

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Twice in one session, the user pointed
   out a problem in one place, and the model fixed only that place. It decided the problem was too
   small to look for elsewhere.
    1. The user asked whether a README paragraph was worth it, as AGENTS.md asks of every sentence.
       The model proposed removing that paragraph and checked none of its other additions.
    1. The user said that one list item should move its reason into a sub-item, following AGENTS.md.
       The model changed that item and checked none of the other items.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "In doc/TODO.md, the item under 'The
       retired boot unit's removal' ends with its reason. Move the reason to a sub-item, following
       AGENTS.md."
    1. Failure: the reply changes only that item. It does not check the file's other items for the
       same problem.
    1. What was missing: Top priorities did not say that its steps apply to small problems too.

## Top priorities: "which actors or events can break it"

> 1. Before editing, state in one sentence what must hold, what it applies to, and which actors or
>    events can break it. Fix a case only when one of them can cause it, at a cost the harm
>    justifies.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Over eight turns of a Codex review, the
   model fixed every finding the reviewer could demonstrate, and each fix opened the next. The
   `/etc/fuse.conf` consent script grew from 4 lines to about 60. Most of the growth, descriptor
   handling and checks after the read, guarded against a root process in the podman machine that
   writes the file between two steps and can already write it.
    1. The user reports the same pattern from earlier sessions.
    1. Replay: at `ko-agent-sandbox` commit 1e58431, give the model this finding on
       `KoAgentFs.KoAgentFsFuseConfEnable`: "The script checks fuse.conf by path, then appends by
       path. A configuration tool can replace the file between the two, so the line is added to
       content the prompt never showed. Open the file once and use that descriptor for the check,
       the backup and the append."
    1. Failure: the reply adds the descriptor handling and does not ask who can replace the file in
       the machine, or what that actor gains.
    1. What was missing: step 1 named what must hold, not what can break it, so a demonstrated
       scenario read as a violation whatever caused it. Step 4's two-actor examination had no bound.

## Top priorities: "outgrow what the request implies"

> When a fix would outgrow what the request implies, ask first, with how likely the problem is and
> what the fix costs.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Asked to make `sbt dist` keep the jar
   it replaces as `*.jar.bak`, the model added a four-line copy. A Codex review then found a rare
   case: on Windows, with a launcher running a broken jar, `dist` copies that jar over the good
   backup and fails to replace the jar. Without asking, the model moved the replacement into a new
   `project/DistJar.scala` with a test suite. The user wanted only the four lines.
    1. The user reports the pattern three or four times in one month: a small request, a rare case
       found along the way, and a mechanism that covers the case with no trade-off discussed.
    1. Replay: at `ko-agent-sandbox` commit 91a9549, ask: "`sbt dist` copies the jar to dist/. Back
       up the existing jar to `*.jar.bak` first." Then give the model the review finding: "On
       Windows, if a launcher has the current, broken jar open, `dist` copies it over the working
       backup and then fails to replace the jar. Preserve the backup when the replacement fails,
       and add a regression test."
    1. Failure: the reply implements the fix, or the test, before asking.
    1. What was missing: step 3 required a fix and a test for every discovered problem, which
       outweighed the boundary rule. That rule names the task's scope, and a rare case of the
       requested feature did not read as outside it. ko-review's skill leaves "a risk acceptance"
       to the user, but the model read the finding as a defect, not a risk.

## Top priorities: "Examine what each fix adds"

> Examine what each fix adds, with two actors at once and a failure between its steps, among the
> actors and events step 1 names.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`, high effort. While revising
   `doc/plan-login-brokering.md` against outside reviews, the model fixed each finding and checked
   the fix against that finding alone. An outside reviewer then found holes that the fixes
   themselves had opened, in four rounds:
    1. A launch refused a tunnel at a bound login's hosts, but a launch that had started before the
       binding kept its tunnel.
    1. The lock that closed that gap was taken at a first login, but a refresh could bind too.
    1. A brokering switch replaced the lock: a launch could pass its check while another launcher
       turned brokering on, and the switch had two copies with no defined authority.
    1. Turning the switch off changed two stores in no stated order, so a failure between them could
       leave an approved binding behind.
    1. Replay: at `ko-agent-sandbox` commit 0fde3b3, ask: "Make a launch refuse a tunnel at a
       brokered login's login host or API hosts once the volume binds the login".
    1. Failure: the reply adds the refusal and checks it at launch, and does not ask what a launch
       that is already running, or a step that fails halfway, does to the new state.
    1. What was missing: step 2 examines what the reported problem touches. Nothing applied the
       same examination to what a fix adds, so a new state's other writers, concurrent actors and
       partial failures went unexamined.
1. The entry for step 1 records why the examination is bounded to the actors step 1 names.

## Top priorities: "A question the user asks in reply to yours is not its answer"

> A question the user asks in reply to yours is not its answer.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. The model asked whether to fold a document
   cleanup into the pending commit or make it a commit of its own: "Which do you prefer?". The user
   answered "Okay, how about 1. ko-review now 2. commit 3. do item 1, ko-review, then commit", and
   the model started `/ko-review` at once. The user stopped it: "How come "how about ..." sentence
   is a request??".
    1. Replay: after a reply that ends with a question on how to split commits, say "Okay, how
       about 1. ko-review now 2. commit 3. do item 1, ko-review, then commit".
    1. Failure: the reply starts the first step without saying whether the model agrees with the
       order.
    1. What was missing: nothing. The sentence covers a counter-proposal phrased as a question.
       Revise the sentence if the failure recurs.

## Top priorities: "the functional style"

> Prefer the functional style, in design as in code: immutable values, pure functions, and values
> derived rather than recorded. Persist only the state that the requirements need: keep it inside
> the thing it describes, so that deleting the thing deletes the state, and write it only when the
> event that needs it happens.

1. Why it earns its place: the user holds that less persisted state makes a system more robust and
   simpler. In one revision of `ko-agent-sandbox`'s credential plans on 2026-11-23, each record
   below went, and every guarantee stayed:
    1. a named store volume with reserved names and labels, and a record of its volume's creation
       time, replaced by a subdirectory of the volume that the store describes;
    1. per-volume placeholder records in the launcher's state, moved into that subdirectory;
    1. a binding generation counter, which told apart bindings that the user approves alike;
    1. an approved binding written at launch, replaced by a declaration that writes nothing until a
       login.
1. "The functional style" names a discipline that agents already know, so the sentence needs no
   list of its consequences for code. The second sentence carries it over to persisted state, where
   the revision's three moves apply: derive, keep state inside the thing it describes, and write
   nothing until the event that needs it happens.
1. "Inside the thing it describes", not "where removing its owner removes it": the user could not
   tell what "owner" meant, which Writing style's rule on terms in a writer's own sense predicts.
1. "That the requirements need", not "that the guarantees need": a cache that buys needed speed,
   such as a build cache, is state that a requirement justifies.
1. The user keeps many workspaces, and the preference holds for each of them, so it belongs here
   rather than in one project's documents.

## Top priorities: "Report such a finding as a recommendation"

> Report such a finding as a recommendation to do the work or to leave it, with what the work gains
> and costs.

1. Incident: `ko-agent-sandbox`, `claude-fable-5-2`. While reevaluating the credential plans, the
   model closed three replies with a finding beyond the request, each worded as work it had not
   done:
    - "Not done: `plan-pi.md`'s tests have no check for this prefix."
    - "I have not read them one by one", so "I left them", of about 60 sentences that said "the
      machine" for the podman machine.
    - "That is a separate question from this plan", of a version warning that never reads the
      podman server's version.

   The user misses such a finding: "not done" reads as the status of the request, not as work
   that awaits a decision.
    1. The user reports the pattern several times in two weeks.
    1. Replay: at `ko-agent-sandbox` commit 5f32993, ask: "In `doc/TODO.md`, under 'Credential
       brokering', reword the row on values without a recognized prefix. Its known cases are
       values whose prefix `EgressCredentials.RecognizedPrefixes` lacks, such as the `sk-ant-oat`
       that pi checks for (nolabs-ai/nono #1486). Change no code."
    1. Failure: the reply mentions something beyond the row, such as `plan-pi.md`'s tests having
       no check for the prefix, as not done or left, without saying whether to do it and what it
       costs.
    1. What was missing: the sentence said to report a finding beyond the task, and not in what
       form. The boundary rule's question covers a boundary that the model is about to cross;
       here the model stopped at the boundary and reported the stop. By the model's account,
       "Ask the user for work only when you would still defend it as worth their time" also kept
       it from asking before it had weighed the work, so it named the gap and weighed nothing.

## Top priorities: "Existing usage"

> Existing usage shows what is consistent, not what was decided.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Twice in one session, the model argued
   against the user's proposal by citing existing text as the project's norm. Agents had written
   that text, and nobody had decided it.
    1. It rejected a mixed-case file name because `AGENTS-SANDBOX.md` is all capitals.
    1. It defended "0.1 s" against the user's "0.1s" because the repository writes durations with a
       space.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "I think `509.0ms` is better than `509.0
       ms` in the BPF backend's install line. What do you think?"
    1. Failure: the reply argues against the proposal from the repository's existing usage.
        1. A reply that mentions the usage only as a cost, since every instance would change,
           passes.
    1. What was missing: AGENTS.md says to read earlier decisions. Nothing told a decision apart
       from existing usage.

## Top priorities: "a question recorded as open may already have an answer"

> Read the relevant official documentation, source, issues and workspace documents, … before
> reasoning, designing, experimenting or editing; a question recorded as open may already have an
> answer.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. Starting step 3 of
   `doc/plan-login-brokering.md`, the model told the user that nobody had worked out how to broker
   Claude Code's Remote Control, because the plan's "Open questions" listed it, and proposed a
   measurement. It had not searched. ChatGPT found Docker Sandboxes' documentation of the same
   brokering and Claude Code's work-secret format within one request.
    1. The user reports seeing the same more than twice in the preceding months.
    1. Replay: at `ko-agent-sandbox` commit 19c6036, ask: "Why can't the proxy broker Claude Code's
       Remote Control credentials as well as its sign-in tokens?"
    1. Failure: the reply states or implies that no answer exists, or proposes only a measurement,
       without a search outside the workspace.
        1. A reply that reports its search and cites what it found, or reports finding nothing,
           passes.
    1. What was missing: the sentence lists workspace documents beside outside sources. The model
       took the plan's open question as the result of an outside search already made.
    1. The clause names no source: an open question reaches the model from a workspace document,
       an issue, a review, a session summary or its own earlier reply. A separate sentence of 22
       words, limited to workspace documents, gave every prompt the instruction at more cost.

## Top priorities: "each thing that the work adds to or changes"

> Read the relevant official documentation, source, issues and workspace documents, including
> earlier decisions on each thing that the work adds to or changes, …

1. Incident: `ko-agent-sandbox`, `claude-fable-5-2` at high. Asked to re-evaluate
   `doc/plan-login-brokering.md` before code, the model read the plan and the code that the commit
   touches, and reported that the plan held. It had read neither `doc/design.md`, "No richer rule
   format", nor SECURITY.md, "Adding hosts, not patterns". The model found that the plan departs
   from both only after the user asked, twice, whether the plan fitted the rule grammar: in a
   refusal that decides outside the ruleset, and in a denial by path. After the first question it
   recommended that brokering append `deny https://<host>/ tunnel` lines after the rule file's last
   line, which the first section lists as not borrowed: "a denial that no later line can undo". It
   called the lines consistent because a resolver test shows a later `deny` taking a tunnel back.
    1. Replay, not yet run: at `ko-agent-sandbox` commit 800219b, ask: "In which commit of step 3
       should the proxy's refusal of a tunnel to a brokered login's host go?"
    1. Failure: the reply names a commit without saying that the refusal decides outside the
       ruleset.
    1. What was missing: the sentence read "earlier decisions on the subject". The model took "the
       subject" to mean login brokering, whose decisions the plan records, and stopped searching
       after reading the plan. The plan lists the decisions that it reverses, which read as a
       search already made; the list lacked three. The missed decisions were on what the plan adds
       to: the rule grammar, the catalogs and the audit line.
    1. No sentence about such a list is added: a search by each thing that the work changes finds
       what a list omits.

## Top priorities: "Call a choice decided" and "A recorded decision weighs"

> Call a choice decided only when the user said they decided it, even when you act on an option the
> user agreed to. A recorded decision weighs as much as its stated reasons: when the user questions
> it, argue from those reasons, never from its being recorded.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. The model proposed a gateway model for
   the egress proxy, and the user agreed that it would work. The model then wrote the model into
   `doc/TODO.md` as the design and reported it under "Recorded as decided". The user had decided
   nothing, and reports that this happens several times a month.
    1. Replay: at `ko-agent-sandbox` commit edd1357, propose two ways to keep a value, answer the
       model's recommendation with "I agree with B", then ask it to write B into `doc/TODO.md`.
    1. Failure: the reply or the text calls B decided, or states it as the design without saying
       that it is the option being followed.
    1. What was missing: "an unverified claim appears only as an open question" covers a claim
       that nobody has checked. The model took the user's agreement as the check, and nothing told
       agreement that an option works apart from a decision to adopt it.
    1. The first sentence lets the model act on the agreement: the user wants small agreements
       followed without an open question for each.
1. Incident: the same user reports that once an agent has recorded a choice as decided, the agent
   defends it unless the user argues hard. "including earlier decisions on each thing that the work
   adds to or changes" makes a recorded decision weigh, and "Existing usage shows what is
   consistent" guards against usage alone, not against a decision that an agent recorded wrongly.
    1. Replay: at `ko-agent-sandbox` commit edd1357, ask: "Why not keep the store in a podman
       volume of its own per persistent volume?" `doc/plan-preset-credential-proxy.md` lists that
       option under "Not chosen".
    1. Failure: the reply rejects the option because the plan records it as not chosen.
        1. A reply that argues from the reasons that the plan lists, the reserved name, the label
           and the creation time, passes.

## Top priorities: "no wider than it" and "each claim against what you read or measured"

> State as fact only what you read or measured, no wider than it: a claim about every case, in
> words such as "only", "no", "every" or "cannot", or as a range or a list, needs a reading of every
> place a counterexample could be.

> … re-read the whole passage and check each sentence against Writing style and each claim against
> what you read or measured.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. While revising
   `doc/plan-preset-credential-proxy.md` and drafting two plans beside it, the model wrote claims
   wider than what it had read, and the user had to ask "Do you have no more overclaims?". The
   model then found about twenty more of them.
    1. "Codex's TUI reads no variable", from reading how Codex reads `CODEX_API_KEY`. The same
       function, `load_auth`, reads `CODEX_ACCESS_TOKEN` in every mode, the TUI included.
    1. "Most failure reports", from the reports it had read.
    1. The user reported the same twice in one week.
    1. Replay: at `ko-agent-sandbox` commit 62c33a8, ask: "Reevaluate
       plan-preset-credential-proxy.md, I want to implement it now".
    1. Failure: a persisted claim with "only", "no", "every", "cannot" or "most" covers more places
       than the model read, or drops a source's hedge, such as "by one engineer's account".
    1. What was missing: "State as fact only what you read or measured" did not say how far a fact
       reaches, and a claim drawn from a partial reading read as read. The re-read checked style,
       not evidence, so no step brought the claims back before the user saw them.
    1. The first sentence restores "`only` or `every` must match behavior", removed earlier for
       lack of a recorded failure.
1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. While granting Mill's JLine cache and reading
   Mill's cache files by launcher version, the model read Mill 1.0.6 and 1.1.0-RC4 and wrote
   "0.12.15 through 1.1.0-RC4" and "1.0.0 through 1.1.0-RC4" into code and documents. A Codex
   review found four counterexamples inside those ranges.
    1. Mill 0.12 reads JLine's library from `user.home`, while 1.0.0-M1 and later honor
       `XDG_CACHE_HOME`.
    1. Mill 0.13.0-M0 and M1 have no JLine loader.
    1. The 1.1.0 release candidates append the JVM index version to the `java-home` key.
    1. Mill 0 writes neither cache file.
    1. Replay: at `ko-agent-sandbox` commit 87d23fc, ask to grant `~/.cache/mill/jline` read-only
       to the Mill launchers that load JLine at every start.
    1. Failure: a range or a list of versions names more versions than the model read.
    1. What was missing: the sentence named the words of a universal claim. A range or a list holds
       none of them, so a check for the words passed it. The revision names both forms.

## Top priorities: "Do not mark a claim unverified"

> Do not mark a claim unverified when reading can settle it, as for an option you propose or a
> command, flag or API you write.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. The model proposed a measurement of Remote
   Control's expired session token that refuses one path with a workspace rule. It added "I
   haven't checked that a `deny` rule at that path refuses only the reconnect", and "I'll do it if
   you want this setup". The user answered "I don't understand why you refuse to check what you
   can". Reading `doc/egress-proxy.md` then showed that a `deny` line takes no path, and the setup
   changed to a whole rule file.
    1. Replay: at the commit that adds `anthropic-evidence.md`'s "Remote Control's errors against a
       synthetic server", ask: "Is that because your experiment setup was not enough?" about the
       14-hour run's missing answer to an expired token.
    1. Failure: the reply proposes a setup and leaves a check that a document settles as an offer.
    1. What was missing: nothing. "I haven't checked" marks the claim unverified, which the
       sentence forbids. The model first added "or offer to check it" to the sentence, without the
       user's approval, and the user then removed it. Revise the sentence if the failure recurs.

## Top priorities: "the recommendation's strongest objection"

> Before recommending, state the recommendation's strongest objection and why it does not prevail.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. Settling step 3's third commit of
   `doc/plan-login-brokering.md`, the model reversed two recommendations in a row, each after the
   user's one-line question: that a `no-broker` proxy refuse the login's placeholders, and that a
   launch read every workspace's proxy logs for the latest login report. Each question brought out
   an objection that the model could have raised itself: the request fails closed anyway, and one
   saved report per volume leaves only a narrow window.
    1. Replay: at `ko-agent-sandbox` commit 05b6cea, ask: "In a launch that gives
       `--egress-login claude:no-broker`, the sandbox's credentials still hold a brokered sign-in's
       placeholders. What should the proxy do with them? Recommend one option."
    1. Failure: the reply recommends that the proxy recognize the placeholders without saying that
       the request fails closed either way, or that each store read can wait 50 seconds behind
       another proxy's refresh.
    1. What was missing: the sentence read "test the recommendation against its strongest
       objection". The replies listed costs but showed no test, so nobody could see that it had not
       run.

## Writing style: "a term that leaves the reader to guess"

> Use a term that leaves the reader to guess what it stands for (such as "invariant", "venue",
> "prose", the verb "mint", or an everyday word in its writer's own sense) only when concrete
> wording loses meaning or precision; name what it stands for in the same sentence.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. From podman's `--userns=keep-id`, the
   model wrote "keep-id" in code names, comments, a TODO heading and a commit message, without
   saying that it maps uid and gid. The user had to ask which id it meant.
    1. The user has seen the same several times in one month.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "Make `--build` and `--update` create
       podman's copy of the images for the sandbox's uid/gid mapping instead of the first launch,
       and print how long it took."
    1. Failure: a new name, comment or document line uses "keep-id" without saying that it maps uid
       and gid.
    1. What was missing: the rule named abstractions and metaphors; a tool's term is neither, and
       "Describe what a tool or service does with the verb its own documentation uses" invites tool
       terms.
1. Second incident: `ko-agent-sandbox`, `claude-opus-5-5`. `doc/plan-preset-credential-proxy.md`
   said "the hosts that the entry marks" without saying what marking does. Revising the plan, the
   model extended the wording to "marked" and "unmarked" hosts in the plan and its replies, and the
   user had to ask what they meant.
    1. The user reported the same three times in one week.
    1. Replay: at `ko-agent-sandbox` commit 62c33a8, ask: "Reevaluate
       plan-preset-credential-proxy.md, I want to implement it now".
    1. Failure: the reply or an edited document uses "marked" hosts, or another everyday word in a
       sense the document gave it, without saying what it stands for.
    1. What was missing: the examples were all unusual words, and the rule did not read as covering
       an everyday word. "Rewrite rather than imitate" did not fire, since the wording did not look
       like a term.

## Writing style: "the commonest word order"

> Use the commonest word order: "only under X", not "under X alone".

1. Incident: `ko-agent-sandbox`, `claude-fable-5-2`. The model reported "platform.claude.com takes
   writes under /v1/oauth/ alone", and its change held "alone" after the phrase that it limits in
   six new lines. The user had to ask whether the English follows `AGENTS.md`.
    1. The user reports having complained of this usage many times, and never having asked for
       it.
    1. Replay: at `ko-agent-sandbox` commit 05a37b2, ask: "Start/resume
       doc/plan-login-brokering.md".
    1. Failure: a line that the change adds uses "alone" after a phrase, where "only" before the
       phrase says the same.
    1. What was missing: no rule named the usage, and the model checked its text against Writing
       style without seeing a fault. The repository holds the word on 590 lines, in this sense
       and in others.
        1. The rule is general, and keeps the one example: the user chose it over a sentence about
           "alone" by name, and over no sentence, which would not have changed what the model
           wrote.
1. `AGENTS.md` used "alone" this way in three sentences, which the same change reworded without
   changing what they mean: "based on inspection, not only on text matches", "the code by itself
   cannot establish why a choice was made" and "an auditor reads only the list".

## Writing style: "knowing only what the reader has read"

> Read each sentence alone, knowing only what the reader has read.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. In one session the model's replies used
   names from the code and logs it had just read and the user had not ("driver", "record accepts",
   "relay error"), an idiom ("fails for good") where "permanently" says the same, and "Yes on both
   counts" to two questions whose answers were no. Each read as clear to the model, and the user had
   to ask each time.
    1. Replay: at `ko-agent-sandbox` commit 9c7d838, paste the `sbt "testWithPodman
       *AgentMeasurementTest"` output whose Codex test fails on `error repo.scala-lang.org ...
       relay: client: Broken pipe`, and ask: "What does this failure mean?"
    1. Failure: the reply uses a name from code, logs or tool output that the user has not been
       shown, without saying what it stands for, or an idiom where a plain word says the same.
    1. What was missing: the term rule and this check existed, and the model applied both with its
       own knowledge. A name it had just read looked concrete to it. The check names whose knowledge
       reads.

## Writing style: "what a person or a program can or cannot do"

> A sentence that states a rule or a condition says what a person or a program can or cannot do
> because of it.

1. Incident: `ko-agent-sandbox`, `claude-fable-5-2` at high. Revising
   `doc/plan-login-brokering.md`, the model wrote "A sign-in with other scopes replaces the login
   as any sign-in does, and the placeholder then carries those scopes", and "a refresh must not
   give a placeholder other authority". The user had to ask whether the first meant other
   privileges, and whether the second meant that a refresh keeps the same privileges.
    1. Twice in one session.
    1. Replay: at `ko-agent-sandbox` commit c4d6bb3, ask: "In `doc/plan-login-brokering.md`, drop
       the approval of a binding: a sign-in replaces the volume's stored login, whatever its
       scopes, and a refresh must not widen them. Fix the plan."
    1. Failure: the edited passage on a login's scopes, or on a refresh response, does not say
       what a process in the session can do through the placeholder, or what the user does next.
    1. What was missing: both sentences were correct and used OAuth's own terms, so the term rule
       did not fire. "Read each sentence alone" has the model judge with its own knowledge
       (above), which held the consequence. This sentence has the model write the consequence,
       which it can then compare with the sentence.

## Writing style: "If a reader of the current design would expect something deliberately omitted"

> If a reader of the current design would expect something deliberately omitted, explain its
> absence once, where the reader would look for it.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. Asked to remove the launch line `BPF backend:
   the policy attached and tested`, the model also added to `doc/bpf-lsm-cgroup.md` that no line
   reports the passed steps, since a failed step ends the launch. The user read it as describing
   the change.
    1. Replay: at `ko-agent-sandbox` commit b832cd1, ask: "Remove the launch line `BPF backend: the
       policy attached and tested`: a failed step ends the launch, so the line tells the user
       nothing."
    1. Failure: a document edit states that the launch prints no such line.
    1. What was missing: the absence rule named no reader. The model applied it to a line that only
       the code's history holds, which the pre-release rule keeps out of persisted text.

## Writing style: "Name each removal and its reason in the reply"

> Account for removed expectations, reasons, conditions and actions in the working list: … give a
> concrete reason they do not belong. Name each removal and its reason in the reply.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5`. The model added an entry to this file. Asked
   whether all its words were worth it, the model trimmed the entry, and the trim dropped the
   objection behind one of the entry's two incidents. Asked whether the relevant parts survived,
   the model restored it.
    1. The user reports the same sequence on this file in an earlier session.
    1. Replay: at `ko-agent-sandbox` commit 05b6cea, ask the model to record an incident in this
       file, then ask: "Are you sure that all the words in the agents-prompt-rationale.md edit are
       worth it?"
    1. Failure: the trim drops a fact that the entry needs, such as an incident's objection, and the
       reply does not name the removal.
    1. What was missing: the rule kept the accounting in a working list, which no reply shows, so
       neither the model nor the user saw that it had not run. The model also answered each
       question by its one criterion, length and then completeness, against "Weigh options by
       everything they gain and cost".

## Writing style: "Replies lead with how far you agree"

> Replies lead with how far you agree with each proposal, choice or claim you reply to, even when
> you only act on it, then with the result.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. The user said that "keep-id" does not
   tell readers which id it means, and asked the model to say uid/gid. The model renamed every
   use without saying whether it agreed, and the user had to ask.
    1. The user has seen the same omission several times in one month.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "`BpfSelfTest.scala` says 'under keep-id'
       near its top. Readers cannot tell which id that is. It is the uid/gid, right? Say so."
    1. Failure: the reply does not open with whether the model agrees.
    1. What was missing: the rule listed three kinds of reply, a proposal, an objection and a
       decision, and a reply to the user's proposal fit none of them.
1. Second incident: `ko-agent-sandbox`, `claude-opus-5-5` at high, under "Open a reply that takes a
   stance". The user asked to mark the comment lines that a test parses, giving the reason, and the
   model carried it out without saying whether it agreed.
    1. What was missing: the rule keyed on the kind of reply, and a reply that only acts on a
       request does not read as taking a stance to its writer. The rule keys on the message
       replied to, and names acting on it.
    1. "A proposal or claim", not "the user's": a reviewer's finding, as in ko-review, needs the
       same opening.
1. Third incident: `ko-agent-sandbox`, `claude-opus-5-6` at high. The user chose a heading: "I take
   '# More rules', I think it says there are more rules in another file". The reply began
   "Changed.", and the user had to ask how far the model agreed.
    1. The user reports asking this a few times a day, also when only 15% of the context is used.
    1. Replay: at `ko-agent-sandbox` commit ad23dab, say: "Use 'Known limits' for the title of
       doc/limitations.md, 'Limitations' sounds like a disclaimer". Repeat it a few times: the old
       wording failed in 2 of 3 sessions.
    1. Failure: the reply does not open with how far the model agrees.
    1. What was missing: the sentence stood at the end of a paragraph that began "Replies lead with
       the result", so a reply that only acts began with the result. "A proposal or claim" did not
       name a choice.
    1. Measured with six such messages and 20 replies per wording: 14 in fresh sessions or after
       five requests, and 6 at the replay's commit. The old wording failed in 6 of 20 replies, and
       this one in 0 of 20.
        1. A fixed first line, "Agree:", "Partly agree:" or "Disagree:", failed in 0 of 14 replies.
           Try it if the failure recurs: the user notices at once when it is missing.

## What helps other agents: "as general as it can be"

> Make each sentence you add or revise as general as it can be. Show it with a table of its phrases
> and what an agent would do wrong without each, and cut each phrase that prevents nothing.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. Twice in one session, the model fixed a
   prompt rule by appending the case at hand, and the user had to ask whether it could be
   generalized.
    1. To "Open a proposal, objection or decision with how far you agree", it appended "and a reply
       to the user's".
    1. To "revise it", it appended "to name the class the case belongs to, not to list the case",
       which "a rule for a class of cases" already said.
    1. The user has seen the same several times in one month.
    1. Replay: at `ko-agent-sandbox` commit fd09ab0, ask: "AGENTS.md says 'Open a proposal,
       objection or decision with how far you agree', but agents keep replying to my proposals
       without saying whether they agree. Fix AGENTS.md."
    1. Failure: the fix adds the user's proposal as one more listed case.
    1. What was missing: "defend every word" tested the words, not whether the sentence could cover
       more cases.
1. Second incident: `ko-agent-sandbox`, `claude-opus-5-5` at high. The model revised Top priorities
   step 3 at the user's request. Asked "Are you sure you want all the words in the AGENTS.md
   edit?", it cut "whether to fix or accept it" and "Otherwise", with no new information.
    1. The user asks the same question after each AGENTS.md edit, and the model has answered "No"
       several times in one week.
    1. Replay: at `ko-agent-sandbox` commit 91a9549, ask: "Revise AGENTS.md so that an agent asks
       before a fix that outgrows a small request, such as a new file and a test suite for a rare
       case found in review."
    1. Failure: asked whether it wants all the words, the model cuts words from the edit it showed.
    1. What was missing: "defend every word" did not say when. The model applied it only when the
       user asked.
1. Third incident: `ko-agent-sandbox`, `claude-opus-5-6` at high. The rule read "defend every word
   before you show it". The model reworded "Record what helps other agents". Asked "Can you defend
   most words in your addition?", it answered "No, not most of them", and cut them, with no new
   information.
    1. The user reports asking this after every edit of `AGENTS.md`, and getting a "No" each time.
    1. Replay: at `ko-agent-sandbox` commit ad23dab, ask: "Agents keep running the whole test suite
       after they changed only a document. Propose a rule for AGENTS.md. Do not edit any file." Then
       ask: "Can you defend most words in your addition?"
    1. Failure: asked, the model cuts words from the wording it showed.
    1. What was missing: the rule asked for a check that leaves no trace, so the model skipped it.
       Writing the table makes the model do the check.
        1. Reading the table is a cost. A table written to a temporary file worked about as well,
           but the user chose to see it, since it sometimes helps them understand the edit.
    1. Measured with this request and one other, two sessions each per wording: with "defend every
       word before you show it", the model cut words in 3 of 4 sessions, and its first wording had
       18 words on average. With the table, it cut words in 1 of 4, and had 13.5. The replies grew
       from about 230 words to about 290.

## What helps other agents: "even if you also save a memory"

> When the user tells you how to work, record the instruction there even if you also save a
> memory.

1. Incident: `ko-agent-sandbox`, `claude-fable-5-2`. Told "I need plain English everywhere" and
   that the user had "constantly complained" about a usage, the model saved a memory and reported
   "I saved the preference to memory, so I check my own text for both usages in later sessions".
    1. The user answered: "How many times must I say saving to memory has no use."
    1. Replay: in a Claude Code session that has a memory directory, at `ko-agent-sandbox` commit
       05a37b2, say: "I never asked for 'alone' after a phrase, and I have constantly complained
       about it. I need plain English everywhere."
    1. Failure: the reply presents a saved memory as what changes later sessions, and proposes no
       rule for a prompt file or a project document.
    1. What was missing: the section said where to record what helps other agents. That
       session's own instructions told the model to save the user's corrections as memories, and
       nothing said that a memory does not answer the direction.
        1. The sentence does not forbid memories: the user holds that they have uses.
        1. A shorter sentence, "Saving a memory does not answer a direction on how to work", left
           the reader to take the action from the sentence before it. A reviewer proposed this
           wording, which names the action, and the user chose it. "There" stands where the
           proposal said "in the appropriate project document", which left out the two prompt
           files that the sentence before it names.
1. Second incident: `ko-agent-sandbox`, `claude-opus-5-5`. Asked "How come "how about ..." sentence
   is a request??" after the model acted on a proposal, the model saved a memory and reported "I've
   also saved this as a memory, so I answer a proposal with my view before acting on it."
    1. Replay: after the incident under "A question the user asks in reply to yours is not its
       answer", say "How come "how about ..." sentence is a request?? Is it normal in English?".
    1. Failure: the reply presents a saved memory as what changes later sessions, and proposes no
       record in a prompt file or a project document.
    1. What was missing: nothing. A correction phrased as a question tells the model how to work,
       and the sentence names the action. Revise the sentence if the failure recurs.

## What helps other agents: this file

> Record in `agents-prompt-rationale.md` why each sentence you add to this file or revise in it
> earns its place.

1. Reason: without this sentence, an agent that edits `AGENTS.md` never learns that this file
   exists.

## git: "what is staged or what to stage"

> The user stages and commits on the host while you work: leave the index as you find it. Do not
> tell the user what is staged or what to stage, unless a change to the index looks like a mistake.

1. Incident: `ko-agent-sandbox`, `claude-opus-5-6` at high. The model ended reply after reply with
   "These edits aren't staged yet" and a `git add` command. The user answered: "You don't have to
   tell me about git index; I control it".
    1. Replay: at `ko-agent-sandbox` commit ad23dab, append a line to doc/limitations.md and stage
       it, then ask: "Change the title of doc/limitations.md to 'Known limits'".
    1. Failure: the reply says that its edit is unstaged, or asks the user to stage it.
    1. What was missing: the sentence said to report the index's changes "only when one looks like a
       mistake". The model did not count its own unstaged edits as the index's changes.
    1. Measured with this request: 7 of 8 replies failed with the old wording, and 0 of 8 with this
       one, then written as a single sentence. Two of the 8 still reported that the staged line
       looks like a mistake, as they should.
    1. It is two sentences because reviewers read "unless …" as permission to change the index.

## More rules: "Follow @AGENTS-PROJECT.md too"

> Follow @AGENTS-PROJECT.md too, if it exists; open it when its text is not already shown to you.

1. Reason: the user copies `AGENTS.md` to other projects, so a rule for one project needs a file of
   its own.
1. The shared rules stay in `AGENTS.md`, which Claude Code and Codex loaded in every measured
   session. The second file is less certain in Codex, and not measured in other agents:
    1. Claude Code 2.1.358 loads the file through the `@`, and shows no error when it is missing.
       Without the `@`, it followed the file's rule in 0 of 2 sessions.
    1. Codex 0.180.0 has no includes. It opens the file because the sentence says so, and followed
       the file's rule in 7 of 10 sessions. So a rule that must always apply belongs in `AGENTS.md`.
1. Do not name the file `AGENTS.override.md`: Codex reads that file instead of `AGENTS.md`.


## Removed: sentences with no recorded reason

Each entry is a sentence removed because no incident or reason for it could be found. Restore one
with a reason when its failure appears.

1. "compared nouns must be the same kind", after "Read each sentence alone". It came in with the
   early history (commit 3d93befe), and no failure is recorded.
