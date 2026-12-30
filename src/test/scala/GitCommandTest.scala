// Which files a command in a Git setting names.

package agentsandbox.launcher

class GitCommandTest extends munit.FunSuite:

  /** The words that look like a path, for a file that no name of `existing` has. */
  private def words(command: String, key: String = "hook.x.command", existing: Set[String] = Set.empty) =
    GitCommand.starts(key, command).flatMap: start =>
      val searched = start.candidates.indexWhere(found => found.endsSearch && existing(found.word)) match
        case -1 => start.candidates
        case at => start.candidates.take(at + 1)
      searched.filter(found => found.isPath || existing(found.word)).map(_.word)

  test("a path, and the script after an interpreter, are the files that a command runs"):
    Vector(
      "./scripts/lint.sh" -> Vector("./scripts/lint.sh"),
      "tools/lint --fix %f" -> Vector("tools/lint"),
      "~/w/lint" -> Vector("~/w/lint"),
      "!./credential get" -> Vector("./credential"),
      "node scripts/lint.js" -> Vector("scripts/lint.js"),
      "/usr/bin/python3.12 -u tools/x.py a" -> Vector("/usr/bin/python3.12", "tools/x.py"),
      ".venv/bin/python check.py" -> Vector(".venv/bin/python", "check.py"),
      "bash -e ci/check.sh" -> Vector("ci/check.sh"),
      "sh -c './a.sh && ./b.sh'" -> Vector("./a.sh", "./b.sh"),
      "FORCE=1 exec './my tools/lint' x" -> Vector("./my tools/lint"),
      raw"./my\ tools/lint" -> Vector("./my tools/lint"),
      "test -t 1 && ./a.sh | ./b.sh; sh c.sh" -> Vector("./a.sh", "./b.sh", "c.sh"),
      ". ci/env.sh; source ci/x.sh" -> Vector("ci/env.sh", "ci/x.sh"),
      "$(git rev-parse --show-toplevel)/ci/x.sh" -> Vector("ci/x.sh"),
      "\"$(git rev-parse --show-toplevel)\"/ci/x.sh" -> Vector("ci/x.sh"),
      "`git rev-parse --show-toplevel`/ci/x.sh" -> Vector("ci/x.sh"),
      "./a.sh \"$(date; ls)\" && ./b.sh" -> Vector("./a.sh", "./b.sh"),
    ).foreach((command, files) => assertEquals(words(command), files, command))

  test("an option's value or a subcommand does not hide the script"):
    Vector(
      "python -W ignore x.py", "perl -I lib x.pl", "node --import tsx x.ts", "bash -o pipefail x.sh",
      "php -d a=1 x.php", "deno run x.ts", "bun run --hot x.ts", "pwsh -NoProfile -File x.ps1", "python -Wignore x.py",
      "perl -Mstrict::there x.pl",
    ).foreach: command =>
      val script = command.split(' ').last
      assertEquals(words(command, existing = Set(script)), Vector(script), command)
    assertEquals(words("node -r ./setup.js x.js", existing = Set("./setup.js", "x.js")), Vector("./setup.js", "x.js"))

  test("the words after a script are its own, also an option that would take code before it"):
    assertEquals(words("python x.py README.md", existing = Set("x.py", "README.md")), Vector("x.py"))
    Vector(
      "python tools/x.py -c tools/x.toml", "python -u x.py -m a.b", "node x.js -p .", "ruby x.rb -e a.b",
      "php x.php -r", "deno run x.ts task", "bash ci/x.sh -c ./a.sh", "bash ci/x.sh -c",
    ).foreach: command =>
      val script = command.split(' ').find(_.contains("x.")).get
      assertEquals(words(command, existing = Set(script)), Vector(script), command)

  test("a word that is no path counts where a file has the name, and hides no script"):
    assertEquals(words("sh build"), Vector.empty)
    assertEquals(words("sh build", existing = Set("build")), Vector("build"))
    for command <- Vector("deno run x.ts", "bun run x.ts", "bun run --hot x.ts") do
      assertEquals(words(command, existing = Set("run", "x.ts")), Vector("run", "x.ts"), command)

  test("a command that names no file, or whose file the text does not tell, gives none"):
    Vector(
      "", "less -R", "npm run lint", "python3 -m black.x", "python -Bc 1.5", "perl -pe s/a/b/", "ruby -ne 1.5",
      "node -e 1.5", "node --run lint", "deno task lint", "deno eval 1.5", "true", "cd tools && ./a.sh",
      "\"$DIR/lint\" x", "$(dirname x)/lint.sh", "'unclosed", "$(unclosed", "sh -c", "node", ".",
    ).foreach(command => assertEquals(words(command), Vector.empty, command))

  test("a program that git starts without a shell is one path"):
    Vector("gpg.program", "core.askpass", "mergetool.x.path", "git_ssh").foreach: key =>
      assertEquals(words("./my tools/gpg -x", key), Vector("./my tools/gpg -x"), key)
      assertEquals(words("gpg", key), Vector.empty)

  test("a setting that holds a command is known by its name, and an alias is the user's own to start"):
    Vector(
      "hook.lint.command", "filter.x.clean", "diff.a.b.textconv", "core.fsmonitor", "pager.log", "gpg.ssh.program",
      "sendemail.cccmd", "submodule.x.update", "browser.x.path", "git_editor",
    ).foreach(key => assert(GitCommand.holdsCommand(key), key))
    Vector("branch.main.merge", "remote.origin.url", "core.excludesfile", "include.path")
      .foreach(key => assert(!GitCommand.holdsCommand(key), key))
    assert(GitCommand.isAlias("alias.deploy") && GitCommand.isAlias("alias.deploy.command"))
