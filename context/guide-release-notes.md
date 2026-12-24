# Release notes

A release body is two parts: two or three short paragraphs written by hand, and
GitHub's generated list of merged PRs appended beneath them.

The prose is a **claim about what changed**, in the same register as
`SECURITY.md`: what breaks, what is true now, and what the reader must do. The
PR list already says what landed, so the prose never restates it.

## Where it lives

One file per tag, `docs/release-notes/v<version>.md`, copied from
`TEMPLATE.md` and committed with the change it describes — so the prose is
reviewed before the tag exists, not written under time pressure after.

`release.yml`'s `notes` job runs `.github/scripts/check-release-notes.sh`
against it and the whole release gates on the result: no notes, no release.
`build` waits on that job, so a malformed file fails in seconds rather than
after two native legs. `publish` then fetches the PR list from
`POST /repos/{owner}/{repo}/releases/generate-notes` and publishes prose plus
list as one body.

`ci.yml`'s own `notes` job runs the same script on each pull request — over
every `docs/release-notes/v*.md`, and by name over the file for the version in
the manifest, so a bump that forgets its notes fails at review time rather than
with the tag already pushed. It is a required check on `main`, so a red `notes`
blocks the merge and the tag cannot get ahead of the prose.

The file is hard-wrapped, and GitHub renders every newline in a release body as
a line break. So the `notes` job hands `publish` the output of
`.github/scripts/join-paragraphs.sh`, which puts each paragraph on one line. The
budget below counts the lines of the file, before that.

## When several branches converge on one release

One release holds one notes file, so concurrent branches cannot each commit their
own. The first branch to need the file creates it; the **last to land owns the
final text** and rewrites it to cover every change in the release, being the only
one that can see them all.

A non-owning branch carries no file. It puts its one-sentence claim verbatim in
its **PR body**, so the prose is reviewed against the diff it describes even
though it does not ship from there; the owning branch's PR is where that prose is
reviewed as prose. Agree the sentences across the branches before any of them
lands — merging three accounts afterwards is the time pressure the convention
exists to avoid.

There is no allowance per change. The owner's rewrite fits every change into one
file within the budget below, which is a ceiling for the release and not a sum of
per-branch shares (#193).

**The checker is a budget gate, not a truth gate**, so convergence is where a
false claim ships green. A sentence that was true when its branch wrote it can be
falsified by a sibling that lands after it, and nothing in CI reads the two
together: the notes job counts paragraphs and lines, and `notes` passing says
only that. The owning branch therefore re-reads every sentence against the merged
tree, not against the branch each came from.

Two shapes go stale this way and are worth looking for by name. A **negative
universal** — *"no `decision=` value is added or removed"* — is falsified by any
sibling that adds one, and the alpha.12 round had exactly that. So is a claim
about **a cap, a count or an ownership**: *"`--max-rounds` moves a cap the session
no longer holds"* was true of its own branch and false once the branch that moved
the cap landed. Both were caught in the merge order by hand. A claim scoped to
what its own change does survives a sibling; a claim about the whole surface does
not.

## The budget

Three paragraphs, thirty lines, and prose alone: no headings, bullets, quotes,
code blocks or tables. The checker enforces all of it. Anything longer belongs
in `context/` or on an issue, linked from the prose. A paragraph break is a
change of subject, not a way to spend the allowance: two that share one are one
paragraph.

Thirty is a ceiling, not a target, and the shortest notes that carry every claim
are the best ones. A reader who stops after the first sentence must not be
surprised later, which gets harder with every sentence added.

## What earns its place

- **Bold the claim.** `**A write grant handed out read in the child.**` A reader
  scanning bold text gets the release.
- **The upgrade hazard, first.** If something breaks, it is the first sentence.
  If nothing does, say so — absence of change is information.
- **Quantify when it is load-bearing.** *"on a 6.18 kernel whose effective
  Landlock ABI is V8, every run was partly enforced"*. A severity claim without
  a number is an opinion.
- **The consequence a reader would not predict.** PID namespaces: an unhandled
  `SIGTERM` is ignored, and `/proc/self/stat` disagrees with `getpid()`. Neither
  follows from "process lifetime is now enforced".
- **An issue number per substantive item**, `(#50)`. The one place issue
  archaeology belongs — `CLAUDE.md`'s comment pass cuts it from code.

Not: a per-PR summary, a theme-by-theme tour, a verification checklist, or
anything the generated list carries.

## Verification, after the fact

A claim that the published archive was downloaded and exercised has to be true
when written, and the artifact does not exist until `publish` has run. So it is
not in the committed file. Exercise the archive, then amend the published body:

```sh
gh release edit <tag> --notes-file notes.md
```

Text added there is not wrapped, because nothing joins it.

Within the same budget still. A verification note that pushes the prose over it
is a sign it belongs on an issue.

**It belongs to the cut in progress, not to a backlog.** The note closes the gap
between `publish` and the first download, so it is written while that tag is the
one `SECURITY.md` supports — the latest pre-release. A superseded tag is not swept
later: the reader who lands there has nothing to act on but the upgrade, and a
note dated long after the tag reads as a release-time check that never happened.
One written late anyway carries its date and says it was after the fact, as
`v0.1.0-alpha.15`'s does.

## Two things that are not release notes

- **A migration guide.** If upgrading needs more than a sentence or two, the
  hazard is too large for an alpha's notes; say so and link an issue.
- **A roadmap.** What is planned goes on an issue, on a milestone — see
  `CLAUDE.md`.
