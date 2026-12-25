# Suspicious Live Detection

A live forensic review tool for a workstation you have in front of you.

You tell it what counts as suspicious, you tell it which artifacts to read, and you give it a time window. It reads the machine with ordinary forensic sources that exist on every Windows and Linux install, then shows what ran inside that window and what the evidence for it is.

It does not rely on an agent, a log server or anything installed beforehand. It is a single executable with a graphical interface. Put it on a flash drive, run it as administrator, get a case folder back.

![Setup screen](assets/img/setup.png)

## What makes it different

**Suspicious is whatever your profile says it is.** The tool has no fixed idea of what it is hunting. A profile is a set of signatures: program names, path fragments, configuration files left behind, domains, listening ports, installed packages, browser extensions. Swap the profile and the same engine looks for something else entirely.

Five profiles ship with it:

| Profile | What it looks for | Signatures |
|---|---|---|
| ai tooling | AI assistants and agents, local model runners, editor extensions, AI chat and homework sites, interview and exam helper services | 458 |
| malware | Living off the land binaries, credential dumpers, implants and beacons, shadow copy deletion, paste and tunnel services, programs running from temp or the recycle bin | 109 |
| remote access | Remote control and screen sharing software, their connection logs, tunnels and overlay networks, the ports they listen on | 86 |
| hacking tools | Scanners, fuzzers, proxies, password crackers, directory and credential attack tooling, reverse engineering and debugging tools | 97 |
| data movement | Cloud sync clients, transfer tools, archivers before a copy, file drop and paste sites, usb writers | 91 |

You can tick **one or more at the same time**. They merge into one set: every list is unioned, and where the same thing appears in two profiles the higher score wins. Ticking ai tooling together with remote access means one pass looks for both.

You can also make your own. Create an empty profile and add entries by hand, copy an existing one and change it, or upload a json file by typing its path or dragging it onto the window. Profiles live beside the executable, one json each, so they travel with the flash drive and are easy to share with the rest of your team.

![Detection profiles](assets/img/profiles.png)

## Two ways to run it

### Live process map

Watch the process tree of the machine redraw itself every few seconds. Parent to child, with the program name, pid, user and how many children sit under each box.

- Red: the program matches a signature in the selected profiles.
- Green: the program started while you were watching.
- Grey: already running when you started.

Kernel threads are hidden by default. Click any box for the full command line, image path, start time, memory and parent. Drag to pan, scroll to zoom, filter by name or pid, hold the picture to stop it moving. No case needed, nothing written to disk.

![Live process map](assets/img/live-process-map.png)

### Live collection

The full pass. You pick a time window, tick the artifacts you want, and it writes a case. Thirteen sources to choose from:

| Source | What it gives |
|---|---|
| live processes and sockets | what is running right now, with command lines, owners and listening ports |
| browsers | history, downloads, typed searches, session files and extensions from 42 Chromium and 13 Gecko profile paths |
| registry hives | run keys, services, UserAssist, MuiCache, RecentDocs, WordWheelQuery, usb history |
| amcache | programs that have existed on disk, with sha1 and first seen time |
| prefetch | execution proof with run count and the last eight run times |
| event logs | process creation, service installs, logons, Sysmon when present, log clearing |
| srum | per program network use and the hour it happened |
| scheduled tasks | task definitions and the command each one runs |
| user profiles | shell history, recent files, link files and jump lists |
| recycle bin | deleted files with their original path and deletion time |
| file walk | models, archives and programs in the places they do not belong |
| raw volume | the master file table and the usn journal, for files created and deleted during the window |
| virtual machines | VirtualBox, VMware, Hyper-V, QEMU and WSL, opened from their disk images and read with the same artifacts as the host |

**The more you tick, the longer it takes.** A host only pass with the common artifacts finishes in seconds. Adding the raw volume and a 100 GB virtual machine disk turns that into minutes. Three presets set the ticks for you: Fast reads the host and keeps no copies, Balanced adds machines that ran during the window, Everything opens every machine and keeps a hashed copy of every artifact it read. Each stage prints how long it took, so you can see where the time went and untick the expensive ones next time.

## The window is the point

Everything is judged against the time window, not against a flat list of what the machine has ever done.

A program is reported with how it relates to the window: started inside it, started before it and still running, started before it and ended inside it, active throughout, ended inside it. That is why a program started two hours before a six hour window and still running when you arrive is reported, and a program that ran last week is not.

Browser records work the same way. Urls carved out of session and leveldb files carry no visit time, so they get their own class rather than being silently dropped: a tab opened before the window and still open when you arrive lands there, which is usually the thing you were looking for.

![Alerts](assets/img/alerts.png)

Each finding carries a score, a plain sentence saying what was found, and the evidence rows behind it. Nothing is asserted without the artifact it came from.

![Browser](assets/img/browser.png)

Browser records group by site with the time span, how many had no timestamp, and which browser profiles they came from.

![Process list](assets/img/process-list.png)

![Workstation](assets/img/workstation.png)

## Coverage, because absence is evidence too

Every source reports what happened to it: collected, empty, missing, disabled, truncated or failed to parse. If the event log was cleared, if prefetch is turned off, if a browser history is empty on a machine that has clearly been used, if you ran without administrator rights and half the hives were unreadable, the case says so.

A report that says nothing was found means nothing unless you also know what was looked at.

![Coverage](assets/img/coverage.png)

![Artifacts](assets/img/artifacts.png)

## When you would want this

- **Competitions.** Someone wins a round in a way that does not look right. You have the machine in front of you and twenty minutes before the next round. Pick the ai tooling profile, set the window to the round, and read the result.
- **Exams and interviews.** A proctored technical test where the rules say no assistant. The question is whether one was running, and whether a chat site was open in a tab that is still open.
- **A first look during an incident.** Before you image the disk, you want to know what ran in the last six hours and whether anything is still running. Swap to the malware or remote access profile.
- **Lab and range work.** Hand the same flash drive to students so they see which artifacts prove execution and which only prove presence.
- **Checking your own machine.** Point it at yourself with the data movement profile and see what has been syncing.

## What it does not do

It does not quarantine, kill or block anything. It reads, scores and reports. It is not antivirus and it is not an EDR agent.

It will not tell you who was sitting at the keyboard. It tells you what ran, when, and which artifact says so. Reaching a conclusion is still your job.

## Build

Needs the Rust toolchain. Linux and macOS:

```
./build.sh
```

Windows, PowerShell:

```
.\build.ps1
```

Both produce one executable, `sdetect`, in `bin/linux` or `bin/win`. Copy that folder to the flash drive.

Run it as administrator on Windows or with sudo on Linux. Without those rights the registry hives, event logs and other users' profiles cannot be read, and the tool says so on the first screen and again in coverage.

Add `--tests` to either script to run the test suite first.

## Layout of a case

Collection writes a folder next to the executable, one per run, so a second run never overwrites the first:

```
case/<workstation>/<date and time>/findings/
    alerts/            findings as csv and json
    artifacts/         hashed copies of what was read, when you ask for them
    browser/           ai site visits and all visits
    coverage/          what was read, what was missing, what failed
    events/            the timeline, one csv per category
    live/              the process and socket snapshot
    process-map/       a gantt view of the window
    process-tree/      parent to child
    processes/         one row per program with its window relation
    timeline/          everything, sorted by time
    virtual-machines/  the machines found and what was read inside them
    workstation/       hardware, disks, network, users
    case.db            the whole case as sqlite
    report.html        a report you can hand to someone else
```

## A note on this

The idea is not new. Plenty of people have built this, and several have built it much further than I have. I wanted one that worked the way I think about the problem, with the profiles in my hands rather than baked in, so I wrote it. Sharing it in case it is useful to someone else.

## License

MIT. See [LICENSE](LICENSE).
