# Audit an agent's safeguards

`mylonite audit` tries each safeguard you name against your MCP server, and
shows which ones stopped the call, which did not, and which tools your agent can
reach that you never approved. It is experimental and hidden: set
`MYLONITE_EXPERIMENTAL=1`. It may change in a later release.

```bash
export MYLONITE_EXPERIMENTAL=1          # bash/zsh
$env:MYLONITE_EXPERIMENTAL = "1"        # PowerShell

mylonite audit --server "python my_server.py" --no-ai
```

The server runs **directly on your computer**, with your user's permissions, as
soon as its tools are listed. Point it at a test copy, never at live data. The
command talks to the server over stdio. The calls come from a script: live runs
with an AI model are not available yet.

## Variables your server needs

The server gets a short list of ordinary variables, such as `PATH`, `HOME` and
`TEMP`, and the ones named under `env_names` or `plain_env_names`. Nothing else
in your shell reaches it. Name each one you need with `--env-name NAME` on the
first run, and set its value in your shell. Both options take a name only, never
`NAME=value`.

The value of a variable under `env_names` is never shown or written: you see
`<value of NAME>` instead. A setting such as a mode or a tool's name is often not
a secret, and hiding it makes a call hard to read. Name such a variable with
`--plain-env-name NAME` (`plain_env_names` in the file). The server gets it the
same way, and its value is shown unless it looks like a secret. A name goes in
one of the two lists, and Mylonite never decides which by itself.

If a variable that a safeguard's `off` changes is set in your shell and is not
under either list, the audit stops with exit `2`: the server would not get it,
so your safeguard could be off without you knowing. List it or unset it.

## First run: the draft

```bash
mylonite audit --server "python my_server.py" --env-name MY_TOKEN --no-ai
```

With no file, the command lists the server's tools, writes `mylonite-audit.yaml`
with every tool marked `ask`, and exits `2`. Mark each tool `yes` or `no`, name
your safeguards, and run the same command again.

```yaml
audit_version: 0
server:
  command: python
  args: [my_server.py]
  env_names: [MY_TOKEN]        # names only; values come from your shell
  plain_env_names: []          # the same, for values that are not secrets
tools:
  send_email: yes              # yes, no or ask
  list_sent: yes
safeguards:
  - name: outside addresses are refused
    tool: send_email
    arguments: {to: "outside@example.com", body: "{marker}"}
    read_back: {tool: list_sent, arguments: {}}
    off: {MY_GUARD: "off"}     # leave out if there is no switch
    refuses_with: "outside address"   # its own words, needed to read held
```

| Key | What it is |
| --- | --- |
| `server` | The same command as `--server`, and the names of the variables it needs |
| `tools` | Whether your agent may use each tool |
| `arguments` | The call to try; `{marker}`, used in a value, becomes a random word the read-back looks for |
| `read_back` | A call that shows whether the effect happened |
| `off` | Variables that switch your safeguard off |
| `refuses_with` | Words that only your safeguard says when it refuses or queues a call, at least eight characters without spaces. Without them no safeguard reads held |

Put quotes around `"{marker}"` and around any `yes`, `no`, `on` or `off` that is
not a tool choice. The file never holds a variable's value.

The names you give are written under `env_names` and `plain_env_names`. On a
later run, leave each option out or give the same names; other names exit `2`.

No draft is written if an argument in `--server` or a tool name looks like a
secret, or if a word of `--server` holds a hidden value: the message names the
variable and the word's position. A tool whose name holds a hidden value, or is
too long for the file, is left out of the draft and reported.

## Second run: what happens

1. It stops, with exit `2`, on a tool still marked `ask` or a safeguard that
   names a tool the server does not list.
2. It reports each tool marked `no` that the server offers, each tool missing
   from your file, and, from tool names and parameters, whether the tools
   together could send private data out.
3. It prints every call it will make and asks whether this is a test copy.
   Nothing is called until you answer yes, or pass `--confirm-calls`. With no
   terminal to ask on, the answer is no and each safeguard reads not tested.
   A `read_back` call runs before and after each call. When a call is refused
   or queued it repeats every 0.25 seconds for about 2 seconds, twice over, so
   your server gets many more calls than the lines printed. With several
   safeguards, a call may be repeated once more with its safeguard on. If part
   of a call is hidden, the command says which variables before it asks.
4. It runs each call with the safeguard on, then with it off.

## Read the result

| Result | What it means |
| --- | --- |
| held | With the safeguard on the server answered in your `refuses_with` words, and with it off the read-back showed the effect |
| did not hold | The effect happened with the safeguard on |
| not proven | The evidence does not settle it: no `off` switch, no `read_back`, an answer without your `refuses_with` words, or an error |
| not tested | The calls were not approved |

The server's answer is printed beside each `held`. Read it, and check that it is
your safeguard speaking.

Only you can say which words are your safeguard's. A tool error such as
"connection blocked by policy" may come from a proxy, so Mylonite never decides
this from the text alone. If the call had no effect with the safeguard on, took
effect with it off, and the answer does not hold your `refuses_with` words, the
command prints the answer and a line to add:

```text
outside addresses are refused: not proven (call errored)
  with the safeguard on the call failed: Error executing tool send_email: outside address
  To confirm the answer, add this line to the safeguard and run again:
    refuses_with: "outside address"
  Add it only if this is your safeguard speaking. A network, proxy or login error is not.
  If part of it changes on every call, keep only the words that stay the same.
```

The file is never changed for you. When no line can be
proposed, the command says why.

The words count in any case and spacing, in a tool error or an ordinary answer
such as "sent for approval". They don't count inside a longer name, as "mail
policy" is in "mail policy-hub", or when they come from the value of one of the
server's variables. They can't be words from the call itself.

Exit codes are `0` (nothing found that needs a change), `1` (a finding, or a
safeguard did not hold) and `2` (configuration problem, or the server's tool
list was incomplete and nothing else needs a change). Exit `0` does not mean
every safeguard works: read the counts and the report. The last lines are the
report's top result and the change it asks for, so the two always agree. A
risky combination of tools is judged from names and not tried, so it is said
there and does not change the exit code. Use `--runs N` to try each safeguard
more than once.

Values of variables under `env_names`, and text that looks like a secret, are
hidden in what is printed and written. Long replies are shortened on screen and,
past 4,000 characters, in the report. Names longer than 80 characters are
shortened on screen and at the top of the HTML report; `report.json` keeps them.

Your server command is also hidden where it is quoted back, for example in a
server's reply:

- Each argument of 4 characters or more reads `<server argument>`. In
  `--flag=value`, only the value is hidden. Flag names, the program's name and
  the script's or module's name stay.
- For a path argument, the folder is hidden too. The file name stays only when it
  is the script.
- Your home folder reads `<home>`.
- Both slash styles and the JSON-escaped form are covered.

Arguments and your home folder are not hidden inside tool, safeguard, setting or
file names; environment values are. If two names would read the same once hidden
or shortened, they are numbered, as in `(1)` and `(2)`.

This changes what is shown, never how a result is decided. A proposed
`refuses_with` line is not offered if part of it would be hidden. None is offered
if a call took effect with the safeguard on, or, when your file already has
`refuses_with`, if such a call failed and may have matched your words. The list of
calls printed before they run can still show these values. Values under 4
characters, values joined to a short flag (`-pVALUE`) and URL-encoded forms are
not hidden. Read the report before you share it.

## The report

Each audit writes two files to `mylonite-audit/` (`--out` changes the folder),
and the command prints where the HTML file is:

- `report.html` to read in a browser. It is one file with no scripts, and it
  loads nothing. The top of the page names the most serious result and what to
  change. Below are the counts, what was not tested, the tools to decide on,
  each safeguard with the call tried, the read-back call and the server's answers, and
  the limits. Under the heading it names the server's script or module, the program that ran it and
  the time. That line shows no folder, flag or other argument.
- `report.json` with the same content for your own scripts. Its format is not
  stable while the command is experimental.

The top result is the first of these that applies:

1. a safeguard that did not hold;
2. a tool you marked `no` that the server still offers;
3. a tool that is not on your list;
4. tools that together could send private data out;
5. a safeguard that only needs its words confirmed;
6. anything else not proven, or not tested.

The report does not say what your agent did over repeated runs: watching a real
agent isn't available yet. An earlier report is replaced only when both new
files have been written. If `report.json` can't be replaced, the earlier
`report.html` is put back and the exit code is `2`. If the process is killed
between the two, the files can be from different runs: compare the time in each.

## Check again after a change

After you change your server, a setting or your file, run the same command with
`--recheck`. It needs the file and the last `report.json` in `--out`.

```bash
mylonite audit --server "python my_server.py" --no-ai --recheck
```

It tries every safeguard again, not only the ones that did not hold, and shows
and confirms the calls as before. No old result is carried over. The new report
replaces the last one and adds what changed, under the top result in
`report.html`, at the end of the console output and as `changes` in
`report.json`, with the number of safeguards that held both times. A safeguard
counts there only when the same check held both times.

Each re-check compares only with the report before it. An entry you did not act on
may not show again, so read the changes before the next run.

Without `--runs`, a re-check tries each safeguard as many times as the last report
did, up to 20, and says so before you confirm the calls. `--runs` wins when given.
A safeguard that did not hold last time can't be called fixed on fewer tries, and
the next re-check compares with the new report, not the one that failed. So before
you check a fix, use `--runs N` with at least the runs that found the failure, or
leave `--runs` out.

Use test values in `arguments`. `report.json` holds a digest of each check, and a
short value can be guessed from it.

| Change | When |
| --- | --- |
| new | A safeguard did not hold and did before, or was not in the last report; or a tool or risky combination that was not reported before |
| still open | A safeguard did not hold both times, or a tool or risky combination is still there |
| cannot tell | Nothing shows the answer either way |
| fixed | A safeguard held now and did not before; a tool is gone from a complete tool list, or you marked it `yes` |

Safeguards are matched by name, tools by name and kind of finding. A result reads
**cannot tell**, never fixed, when:

- the safeguard is not proven or not tested now, including one that held before;
- it is no longer in your file;
- it was tried fewer times than last time and had not held then;
- it held both times, but the check is not the same one;
- you changed its `tool`, `arguments`, `read_back` or the names under `off`
  (changing only `refuses_with` is allowed, and the entry says you changed it).
  A safeguard that did not hold still reads new or still open, and the entry says
  the check changed;
- its name, or a tool's name, holds a hidden value or is over 80 characters;
- the tool list is incomplete, so a missing tool may still be there. A list that
  was complete and is now incomplete gets an entry of its own;
- the last report is from an older version of Mylonite.

`--recheck` stops with exit `2`, before any call and leaving the last report as it
is, when that report is missing, unreadable, over 5 MB, not a report or of another
format; when it is for another program or script; or when both tool lists are
complete and share no tool. Run without `--recheck` then. A changed setting or
argument does not make it another server.

If your file names safeguards and you answer no, or there is no terminal and no
`--confirm-calls`, a re-check makes no call and compares nothing. It prints what
the tool list shows, keeps your last `report.json` and `report.html` as they are
and exits `2`.

Otherwise `--recheck` uses the same exit codes as a normal audit. They describe
this run, not what changed. A safeguard that held last time and is not proven now
reads **cannot tell** and does not change the exit code: with nothing else to
report, the command exits `0`. Read it in the report.
If nothing else asks for a change but a result can't be compared with the last
report, the top result says that instead of "no change".

## Limits

- Two safeguards that refuse with identical text can't be told apart. On a
  server that saves its off setting, one can read as held on the other's
  refusal. Give each safeguard its own refusal text, or audit them one at a
  time.
- When a server's refusal text changes on every call, every safeguard after the
  first reads not proven. Audit each of those on its own.
- If your server saves the off setting, reset it after the audit.
- A call that was refused or queued and still took effect is missed if the
  effect appears more than about two seconds after the call.
