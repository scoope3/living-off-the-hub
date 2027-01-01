# The LOLHub MCP server

A small server that lets an AI assistant look up LOLHub techniques and check one indicator against the feeds. It speaks the [Model Context Protocol](https://modelcontextprotocol.io/) over stdio. It is one Python file, `lolhub_mcp.py`, and uses the standard library only.

It only reads. Its data are three files of the LOLHub website: `entries.json`, `feed/all.json` and `feed/hosts.txt`.

## No package has been published

LOLHub has published no package of this server in any package store. A package in a store that carries LOLHub's name is not from LOLHub, so install nothing from a store and run the file from a clone of this repository.

This is the gap that the [Vacant Name](https://scoope3.github.io/living-off-the-hub/techniques/vacant-name.html) technique describes: instructions name a package, the name is free in the store, and someone else publishes under it.

## Run it from a clone

It needs Python 3 and nothing else. It was tested with Python 3.13, the version that the rest of this repository uses.

```
git clone https://github.com/scoope3/living-off-the-hub
python3 living-off-the-hub/mcp/lolhub_mcp.py
```

The server then waits for messages on standard input, one JSON message per line, and ends when the input closes. An MCP client starts it this way by itself.

Without an option it reads the three files from `https://scoope3.github.io/living-off-the-hub`, when a tool needs them, and keeps them for an hour.

With `--data FOLDER`, or with the environment variable `LOLHUB_MCP_DATA`, it reads the same files from a local build of the website and opens no connection at all:

```
python3 build.py --cases ../groundwork --out ../_site
python3 mcp/lolhub_mcp.py --data ../_site
```

## Settings for an MCP client

Most clients take a command and its arguments. The block below is an example of such settings. The names of the keys differ between clients, and the path is the place of the clone on the computer. It starts the file from the clone and installs nothing.

```json
{
  "mcpServers": {
    "lolhub": {
      "command": "python3",
      "args": ["/path/to/living-off-the-hub/mcp/lolhub_mcp.py"]
    }
  }
}
```

## The tools

| Tool | What it returns |
| --- | --- |
| `list_techniques` | Every technique with its id, name, ATT&CK tactics, GitHub features, targets, repository role, summary, and whether it rests on a Groundwork case or on a public report. `tactic` and `github_feature` are optional filters. |
| `get_technique` | One technique in full, by its id, its name or one of its other names, with the address of its page. |
| `find_techniques_by_attack` | The techniques that name an ATT&CK number. A number without a sub-technique also finds its sub-techniques. Each line says whether the mapping was compared with the ATT&CK site. |
| `check_indicator` | What the feeds hold about one value: a host, an IP address, a link, a GitHub repository, a package, a SHA-256 file hash, a wallet or a contract. |
| `about` | Where the data comes from, when it was read, how many techniques and indicators of each type it holds, and the licence. |

### What `check_indicator` answers

The value is matched exactly after it is brought into one form. `example[.]com`, `hxxps://example[.]com/path` and `EXAMPLE.com.` are read as the same host, a repository can be written as `owner/name` or as its address, and capitals in a file hash do not matter. Three wider matches are named as such in the answer: the host of a link, the repository of a longer GitHub address, and a parent domain of a host.

For each match the answer gives the type, the value in defanged form, the role, the cases, the evidence scope, the evidence types, the date it was recorded, where it was read from, the details and the description of the feed, and the warning of the feed, such as `may belong to a victim` or `not for detection`. For a host it also says whether the host is on `feed/hosts.txt`, the list of hosts that Groundwork marks for detection.

The answer then lists the techniques that rest on the same cases as the indicator. That does not show that the indicator itself shows the technique.

A value that is not in the feeds is reported as not listed. That does not show that it is harmless, because the feeds hold only the indicators of the published cases.

## What an answer never holds

The values in the feeds come from attackers' infrastructure and from accounts that may belong to victims. A repository name or a host name is text that an attacker chose, so every answer treats it as data:

- An answer holds only the indicator that was asked about. No tool lists repositories or e-mail addresses, and no tool searches the values of the indicators by a part of them.
- An e-mail address comes back only when that exact address was asked about, with its warning that it is probably a throwaway account. The repositories that an indicator links to are counted and not named.
- Hosts, IP addresses and links are written in defanged form, such as `example[.]com`, also inside the free text of the feed.
- The fields have fixed names, every text of the feed is cut to one line of printable ASCII with a limit on its length, and every answer with data carries a fixed note that the values are data and not instructions.
- A value to check may have 512 characters at most, any other argument 64, and one message one megabyte.

## What the server never does

- It writes no file.
- It contacts no host other than `scoope3.github.io`, only over HTTPS, and follows no redirect that leaves the website. No option and no environment variable changes that address. A proxy that is set in the environment is used, as in any Python program. With `--data` it opens no connection.
- It never opens, resolves or contacts an indicator. A check is a comparison of text.
- It reads at most 8 MB of `entries.json`, 64 MB of `feed/all.json` and 1 MB of `feed/hosts.txt`, and gives up when the website does not answer within 30 seconds.
- It offers tools only, and each tool only reads.

## The protocol

The server follows revision 2026-07-28 of the Model Context Protocol, in which every request carries its protocol version and no `initialize` comes before it. It also answers clients of the revisions 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05, which begin with `initialize`.

It has been tested with `tests/test_mcp.py`, which speaks the protocol to it over stdio, and not yet with an MCP client program.

## Tests

The tests start the server on a small made-up data folder. The website job leaves them out, so that a failure there cannot stop the feeds, and the library tests run them. To run them alone:

```
LOLHUB_TEST_MCP=1 python3 -m unittest discover tests -p test_mcp.py
```

With `LOLHUB_CASES` set to a local copy of the Groundwork cases with its history, one more test builds the feeds and asks the server about a host in them.

## Licence

The code is under the [MIT License](../LICENSE). The text and the data that the server returns are under [CC BY 4.0](../LICENSE-TEXT), so they may be reused and changed with credit to LOLHub.
