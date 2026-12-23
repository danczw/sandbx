# Glossary

The words sandbx uses for a conversation with a model. Vocabulary only: what one
crate owns is its `//!`, and why a choice was made is an `adr-*.md`.

**Agent**:
A named bundle of a prompt, a model and a set of tools that the operator talks
to. It can narrow what the operator granted and never widen it. With no name
given, the default agent answers.
_Avoid_: role, persona, mode, profile

**Message role**:
Who a message in a request is attributed to, user or assistant. Unrelated to
which agent wrote it.
_Avoid_: role on its own

**Operator**:
The person who starts sandbx, sets its grants and answers its questions.
_Avoid_: user, which is a message role

**Turn**:
One message from the operator and everything the model does until it stops,
tool calls included.
_Avoid_: exchange, request

**Session**:
One conversation, made of turns and shared by every agent that takes part in it.
_Avoid_: chat, thread

**Live session**:
A session the operator holds open on a screen and sends one turn after another.
_Avoid_: interactive mode

**Handover**:
A summary of a session, written by its active agent and corrected by the
operator, that opens the next session.
_Avoid_: compaction, which leaves old messages out and summarises nothing

**Transcript**:
The stored record of a session: what was said, and what each tool returned.
_Avoid_: log, history

**Audit trail**:
The record of what sandbx allowed, refused and ran. It holds neither the
conversation nor any tool's output.
_Avoid_: log, transcript
