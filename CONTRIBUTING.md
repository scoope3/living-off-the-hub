# Contributing

## Without writing a file

Open an issue with one of the [forms](https://github.com/scoope3/living-off-the-hub/issues/new/choose): a new technique, a detection rule, or a correction or false positive.

Report a malicious repository or account [to GitHub](https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam), and a vulnerability in GitHub to its [bug bounty program](https://bounty.github.com/). Don't post either one here. Send a vulnerability in LOLHub itself as a [private report](https://github.com/scoope3/living-off-the-hub/security/advisories/new).

## Leave out

Issues and pull requests are public.

- Live addresses. Write `example[.]com`. Only the link to a public report stays as it is.
- Commands that can be run. Describe what they do.
- Files, samples and stolen data.
- Names of accounts, repositories and people, e-mail addresses and wallet addresses. Many accounts belong to victims. Send a correction about one of these as a [private report](https://github.com/scoope3/living-off-the-hub/security/advisories/new).

## A technique

A technique belongs here when a GitHub feature is abused: to reach a person or a tool acting for a person, to get into a project, or to serve an attack that began elsewhere. It needs a source, which is a public report or a Groundwork case. Write one entry per technique, not one per campaign.

1. Fork this repository and copy `templates/technique.yaml` to `techniques/`. Name the file after its `id`.
2. Replace every text that starts with `FILL IN`. `schema.json` says what each value means.
3. Run the check with Python 3.13. It names what is missing or not allowed.

   ```
   python3 -m venv .venv
   . .venv/bin/activate
   python3 -m pip install -r requirements.txt
   python3 check.py --pull-request
   ```

4. Open a pull request.

The template is for an entry based on a public report:

- The report comes first under `references`, with its title. Its host must be in `allowed_link_hosts` in `config.yaml`, and a new host goes into that list in the same pull request.
- Every row under `detection` is `reported` and has the address of the report as its `source`.
- `seen_in` stays empty, and the entry has no `rules` and no `prevention`.
- The page names the first report under `references` as its source.

### With a Groundwork case

Remove `evidence_source`, set `evidence_level` to `followed`, `seen` or `partly-inferred`, and list the case under `seen_in`. Each sighting can say how the case knows it under `observed`, with one or more of `run`, `read`, `page`, `record` and `reported`. A row under `detection` that is `seen in cases` names cases from `seen_in` as its `basis`. A `reported` one names a report of the entry as its `source`.

`prevention` is optional. It holds what an organisation can block, allow or switch on, and each item names a case as its `basis`.

### Artifacts

`detection` holds what a defender can match, in the places `endpoint`, `network`, `repository`, `account` and `package_registry`. Each row has these fields:

- `log` is the log, such as Sysmon or Web proxy. For a repository, an account or a package it is the place to look, such as Commit history, Workflow file or GitHub audit log.
- `event_id` is the id of the event, or a list of ids. Leave it out where there is none.
- `field` is the field, key, column or action, as the log writes it.
- `value` is what the field holds. `*` stands for any text, and a second condition follows as `; Image: *\sample.exe`.

Write a host with `[.]`, and describe a command. A key with a dot, such as `commit.message`, passes when it is in `KEY_NAMES` in `check.py`, and a new one goes into that list in the same pull request.

Write no sentence of advice here. Leave out a sign that has no field and value.

The technique stands under the GitHub feature that `github_feature` names at the top of its list. Its drawing goes into `art.py`, and without one the page shows the hook.

`honest_lookalikes`, `how_to_tell` and `limits` stay in the file for reviewers, and the website does not show them.

### Text

- Say only what the source says, and mark what you concluded. Put what is not known under `limits`.
- End a sentence when the fact is said. Name the source under `references` and not in the sentence, and add no caveat.
- Use plain words and full sentences in plain ASCII, and no text copied from other libraries.
- Give a report's `title` only as the source prints it.
- Leave `earliest_public_report` at `not checked yet` unless you opened the source. Use `match: part` for a report that covers only part of the technique.
- Set an ATT&CK number to `checked` only after you compared it with the ATT&CK site.
- `related` works in both directions.
- Set `updated` to the date of your change.

## A detection rule

A rule is shown on the website only with the numbers it was measured on.

A rule is one Sigma file in `rules/`, named like `some-name.yml`. Its tags say where it belongs, so no entry has to change.

- `tags` name the technique as `lolhub.<id>` and the Groundwork case that shows the behaviour as `groundwork.<case>`. The technique must list that case under `seen_in`, and a technique based on a public report takes no rule. The other tags are ATT&CK tactics and techniques, such as `attack.execution` and `attack.t1059.001`.
- `description` is the sentence that the website shows with the rule. Say what the rule catches and which logs must be switched on.
- `status` says whether the rule was tested. Set `test` only when the rule matched recorded events of the behaviour and stayed quiet on harmless ones. Use `stable` for a rule that has run for a long time without false positives. Every other rule is `experimental`.
- `level` says where the rule stands. `medium` and higher are detections, and `low` and `informational` are threat hunting.
- Its samples are in `tests/samples/`, in a file with the name of the rule and the ending `.yaml`. It lists events that the rule must match under `match` and harmless ones under `no_match`. Write the events for the test and copy none from real logs. The tests run the rule on its samples, and they take away each part of the rule in turn to see that a sample notices it.
- `measured` in the same file says what the rule was measured on. Without it the rule can be merged, and the website does not show it.

  ```yaml
  measured:
    date: '2026-01-31'
    case_texts: {matched: 4, of: 4}
    ordinary_scripts: {hits: 0, of: 8000}
    ordinary_events: {hits: 0, of: 300}
    attack_events: none
  ```

  `case_texts` counts the scripts and commands collected in the case. At least one has to match. Add `what` when these texts are not all scripts as the case met them. It takes one of the phrases in `NOTES` in `check.py`, and a new phrase goes into that list in the same pull request. Write `read in the code` when the values were read in the code of the case and no text can be matched. `ordinary_scripts` is for a rule on PowerShell script blocks, and any other rule leaves it out or says `not applicable`. `ordinary_events` counts the harmless recorded events of the log that the rule reads. `attack_events` counts recorded events of the behaviour, or says `none`. Give whole numbers that you counted.
- It rests on what a Groundwork case shows, or on recorded runs of the malware.
- It is for the reader's own systems, and does not search GitHub or other public places.
- Only the values inside `detection` may hold command words and program names. Hosts, e-mail addresses, wallets, names and comments are refused in the whole file.
- `author` is `LOLHub`.

The website shows a rule when its samples and its `measured` block are in place and `show_detections` is on in `config.yaml`. The rule then stands on the page of its technique and on the Detection page, under Detections or Threat Hunting. Both pages give its case, log, event ID, level, ATT&CK numbers, status and what it was measured on, and `rules/index.json` lists the same for programs.

An entry can still name a rule under `rules`, to give it a sentence of its own. The tags of the rule must then name that entry.

To take rules from another folder with the same layout, run `take_rules.py`. It runs the checks of a pull request, says for each rule why it is refused, and changes nothing until you add `--write`. It edits no entry and removes no file.

```
python3 take_rules.py --from ../detections --cases ../groundwork
python3 take_rules.py --from ../detections --cases ../groundwork --write
```

## After you open a pull request

- GitHub runs `check.py --pull-request` and the tests. To run the tests yourself, install `requirements-test.txt` too and run `python3 -m unittest discover tests`.
- A person reads every change before it is merged. The check knows common patterns and cannot catch everything.
- The website is published from the main branch only.
- The feeds hold only indicators from the Groundwork cases. Nothing from a pull request or an issue is added to them.

For maintainers: a new host in `config.yaml` needs its own look. Confirm that the publisher is real and that the host belongs to it before merging. When an entry from outside names a Groundwork case, compare it with the page of the case, because the check cannot tell whether the case shows the technique.

Text, data and rules are published under [CC BY 4.0](LICENSE-TEXT) and code under the [MIT License](LICENSE). The Git history shows who contributed what, and the pages name no contributors.
