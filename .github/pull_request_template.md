<!--
Thank you. The title becomes the first line of the commit the pull request
is squashed into: what the change does, in a short plain sentence, as
`git log` shows them (CONTRIBUTING.md, "Commit messages"). Below, say what
changes for a user and why. A vulnerability is never reported here: see
SECURITY.md.
-->

## What and why

<!-- What it changes, for whom, and why. Link the issue it closes ("Closes #123"). -->

## Checklist

<!-- Tick what applies; strike out (~~like this~~) what does not, and say why. CONTRIBUTING.md has each rule. -->

- [ ] **Tests.** What changed is tested; a fix comes with a test that fails without it. The local checks pass (CONTRIBUTING.md, "Local checks").
- [ ] **Every language.** Something new or changed in the Rust API reaches the C ABI (`cargo xtask ffi`) and Java, C#, C++, Python, Go and Node.js (`cargo xtask java`, `csharp`, `cpp`, `python`, `go`, `node`), each with its test.
- [ ] **Documentation, in every language.** The guide of each language that is affected says it, with a sample that something checks (`cargo xtask doc-examples`, the bindings' guide tests). A setting has its row in `docs/configuration.md`.
- [ ] **Changelogs.** Each package this changes (rust, c, java, csharp, cpp, python, go, each with its `-agility`, and probe) has its line under *Unreleased* in its `CHANGELOG.md`. A break of the C ABI says so in the C changelog.
- [ ] **No hand-written KMIP numbers.** Tags, enumeration values and masks come from the generated code (`cargo xtask check`); generated files were regenerated, not edited.
- [ ] **For one server only?** Code written because a server departs from the standard has its `INTEROP` note, and is an option that is off by default.
- [ ] **Signed off.** Every commit has `Signed-off-by:` (`git commit -s`): the Developer Certificate of Origin (CONTRIBUTING.md).

<!--
The branch it comes from (docs/branching.md): feature/, fix/, doc/, chore/
into main; release/ and hotfix/ branches are merged back into main.
A release/ branch is a freeze: it takes fix/, doc/, chore/ and Dependabot,
never feature/ (a late feature goes into main, for the next version).
A hotfix/ branch takes fix/ and Dependabot only. Each fix into a release/
or hotfix/ branch is already on main or comes back to it when the branch
is merged back. Any other name fails the check `branch names`, and a
comment on the pull request says the rules; `cargo xtask branches check --head <branch> --base <branch>`
says it before you open the pull request.
-->
