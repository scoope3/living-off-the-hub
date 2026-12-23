# Adding or changing an entry

## What belongs here

A technique gets an entry when both of these are true:

1. A person, or a tool acting for a person, is reached through a GitHub feature.
2. At least one public Groundwork case shows it.

Write one entry per technique, not one per campaign. Reports by others go under `references`. They do not replace a case.

## Steps

1. Copy the file in `techniques/` that is closest to yours. Name the new file after its `id`.
2. Fill in every field. `schema.json` lists the fields, the allowed values and what each value means.
3. Run `python3 check.py --cases PATH`, where PATH is a local copy of the case repository.
4. Run `python3 -m unittest discover tests` if you changed any code. Some of the tests need the packages in `requirements-test.txt`.
5. Commit the entry. GitHub checks it again, builds the website and publishes it.

## Rules the check enforces

- No live addresses. Write `example[.]com`. Links go only in the `url` fields, and only to hosts listed in `config.yaml`.
- No commands that somebody could run. Describe what the command does.
- No names of accounts, repositories or people. Many accounts are stolen or belong to people who were fooled. Credit reports to an organisation or a publication.
- No e-mail addresses and no wallet addresses.
- Only values from the closed lists.
- `related` works in both directions.
- A check marked `seen in cases` names its `basis`. A `suggested` one has none.

The check catches known shapes. It cannot catch everything, so read your entry again before you send it.

## Detection rules

A rule is one Sigma file in `rules/`. The entry names it under `rules`, with one sentence on what it catches and which logs must be switched on.

- A rule is for the reader's own systems. It does not search GitHub or other public places.
- Every rule rests on what a case page shows, or on recorded runs of the malware in a public sandbox.
- A person reads each new rule before it goes in. Only the values inside `detection` may hold command words and program names, and `check.py` cannot tell a pattern from a lure line in every case.
- Hosts, e-mail addresses, wallets, names and comments are refused in the whole file.
- A rule that fails the check is left off the website. Everything else is still published, and the job on GitHub then fails.

## Rules for people

- Say only what the case text says. If you concluded something, say so.
- Say what is not known under `limits`.
- Give at least two checks under `detection` that readers can use on their own systems, or on a tool before they run it. The page shows all of them.
- Give a report's `title` only as the source prints it. Leave the field out if you have not seen it.
- Set `earliest_public_report` to `not checked yet` unless you opened the source yourself. Otherwise give the earliest report you found, and use `match: part` if it covers only part of the technique.
- Set an ATT&CK number to `checked` only after you compared it with the ATT&CK site.
- Use plain words and short sentences. Make no claims about who was earliest.
- Do not copy text from other libraries.
- Set `updated` to the date of your change.
