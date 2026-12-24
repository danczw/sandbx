#!/bin/sh
# Puts each paragraph, list item and quote of the Markdown on stdin on one line,
# because GitHub renders a newline in a release body as a line break.

set -eu

join() {
  awk '
    function flush() { if (held) print text; held = 0; quoted = 0 }
    function hold(line) { flush(); text = line; held = 1 }
    function append(line) { sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", text); text = text " " line }

    fenced { print; if ($0 ~ /^[ \t]*(```|~~~)/) fenced = 0; next }
    /^[ \t]*(```|~~~)/ { flush(); print; fenced = 1; next }

    # Whole lines: prose joined onto the line that closes a comment is not
    # rendered as Markdown.
    comment || /^ ? ? ?<!--/ { flush(); print; comment = !/-->/; next }

    # Blank lines, headings, rules and table rows.
    /^[ \t]*$/ || /^#+([ \t]|$)/ || /^[ \t]*(-+|=+)[ \t]*$/ || /^[ \t]*\|/ { flush(); print; next }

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
of two lines -->
Prose after it
goes on.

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
of two lines -->
Prose after it goes on.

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
}

case "${1-}" in
  --self-test) self_test ;;
  "") join ;;
  *)
    echo "usage: join-paragraphs.sh < notes.md | --self-test" >&2
    exit 2
    ;;
esac
