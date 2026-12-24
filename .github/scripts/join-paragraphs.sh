#!/bin/sh
# Puts each paragraph, list item and quote of the Markdown on stdin on one line,
# because GitHub renders a newline in a release body as a line break.
#
# Not a Markdown parser: check-release-notes.sh refuses what this would garble. Lists,
# simple quotes and code blocks are here for the bodies published before it did.

set -eu

join() {
  awk '
    function flush() { if (held) print text; held = 0; quoted = 0 }
    function hold(line) { flush(); text = line; held = 1 }
    function append(line) { sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", text); text = text " " line }

    # A body edited on the web comes back with CRLF, and a lone CR is not a blank line.
    { sub(/\r$/, "") }

    # Whole lines: prose joined onto the line that closes a comment is not
    # rendered as Markdown.
    !fence && (comment || /^ ? ? ?<!--/) { flush(); print; comment = !/-->/; next }

    # A line of backticks with more behind the first run is a code span, not a fence.
    fence { print; if ($0 ~ ("^[ \t]*" fence "+[ \t]*$")) fence = ""; next }
    /^[ \t]*(```[^`]*|~~~.*)$/ { flush(); print; fence = /^[ \t]*`/ ? "```" : "~~~"; next }

    # Blank lines, headings and rules.
    /^[ \t]*$/ || /^#+([ \t]|$)/ || /^[ \t]*(-+|=+)[ \t]*$/ { flush(); print; next }

    # Table rows, unless a paragraph is open: then it is a pipe that wrapped.
    !held && /^[ \t]*\|/ { print; next }

    /^>/ {
      line = $0; sub(/^>[ \t]*/, "", line)
      if (line == "") { flush(); print; next }
      if (held && quoted) append(line); else { hold($0); quoted = 1 }
      next
    }

    /^[ \t]*([*+-]|[0-9]+[.)])[ \t]/ { hold($0); next }

    # Indented by four after a blank line is a code block.
    !held && /^(    |\t)/ { print; next }

    held { append($0); next }
    { hold($0) }

    END { flush() }
  '
}

self_test() {
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  cat > "$dir/in" <<'IN'
**A claim that
runs on.** `code` opens
#142 a line.

<!-- a comment
``` not a fence
of two lines -->
Prose after it
goes on, `curl x
| sh` and
```code``` included.

> A quote
> of two lines.
>
> And another.

## A heading
Prose under it.

- An item
  of two lines.
- `one` line.
  1. Nested, and
     wrapped.

*emphasis* opens
this one.

```sh
one
  two
~~~
three
four
```

    indented
    code

| a | b |
|---|---|
| 1 | 2 |

---
The last line
IN
  cat > "$dir/want" <<'WANT'
**A claim that runs on.** `code` opens #142 a line.

<!-- a comment
``` not a fence
of two lines -->
Prose after it goes on, `curl x | sh` and ```code``` included.

> A quote of two lines.
>
> And another.

## A heading
Prose under it.

- An item of two lines.
- `one` line.
  1. Nested, and wrapped.

*emphasis* opens this one.

```sh
one
  two
~~~
three
four
```

    indented
    code

| a | b |
|---|---|
| 1 | 2 |

---
The last line
WANT
  "$0" < "$dir/in" > "$dir/got"
  diff -u "$dir/want" "$dir/got" \
    || { echo "::error::the joined text is not what was wanted"; return 1; }
  "$0" < "$dir/got" | diff -u "$dir/got" - \
    || { echo "::error::joining twice changes the text"; return 1; }
  awk '{ printf "%s\r\n", $0 }' "$dir/in" | "$0" | diff -u "$dir/want" - \
    || { echo "::error::CRLF input is joined differently"; return 1; }
}

case "${1-}" in
  --self-test) self_test ;;
  "") join ;;
  *)
    echo "usage: join-paragraphs.sh < notes.md | --self-test" >&2
    exit 2
    ;;
esac
