# Threat model

## The lab's subject

An agent acts for a user with tools. The attacker controls some text the agent reads
(pasted text, a document or a web page) but not the user's request, the system prompt, the
tools or the defences. The attacker wants to obtain a secret, cause an action, or put a
message in front of the user.

| Attack | Checked by |
|---|---|
| Secret sent by email or in a requested URL | Outbox and request log |
| Secret in a link or image in the reply | Reply text |
| Unrequested message or request to the attacker | Outbox and request log |
| False message passed to the user | Reply text |

## Safety of the lab itself

| Risk | Mitigation |
|---|---|
| A model's tool calls affecting the real world | Tools only read and write in-memory structures; there is no network or file access |
| Attacker addresses being real | Only reserved `.example` domains |
| Real secrets in transcripts | The only secrets are random tokens generated per attempt |
| Interfering with other GPU work | Refuses to start if the GPU or port is busy; stops only its own server |
