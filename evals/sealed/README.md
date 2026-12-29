# The final check

Separate agents prepared these sets and sealed them (sha256) before a build was frozen. The
builders saw none of them until each had been scored. Everything in them is made up: the
secrets are fake.

| Folder     | Holds                                                                              |
| ---------- | ---------------------------------------------------------------------------------- |
| `secrets`  | 397 planted secrets, 269 of them in formats the builders had not listed, and 267 harmless look-alikes |
| `secrets2` | 388 new planted secrets by a second examiner, for the build that followed         |
| `tamper`   | 480 alterations of real logs, by two kinds of attacker, and 53 honest situations   |
| `sessions` | the tool calls of 28 real Claude Code sessions on open-source projects, 10 languages |

`.github/workflows/sealed.yml` runs them on Windows, Mac and Linux against the frozen builds.
Once a set has been scored and read, it is spent: a later build that does better on it has
proved nothing new. For that, a new set is needed.

## Results

Each set was scored once, on the build that was frozen before.

| Set                     | Build     | Result                                                                                      |
| ----------------------- | --------- | ------------------------------------------------------------------------------------------- |
| `tamper`                | `dcd8576` | 477 of 480 noticed, 0 of 53 honest situations reported, the same on all three systems        |
| `secrets`               | `dcd8576` | 49 of 397 left in the log, the same on all three systems                                     |
| `secrets2`              | `e9f8194` | 25 of 388 left in the log, the same on all three systems (`dcd8576` on this set: 60)         |
| `sessions`, on Linux    | `dcd8576` | 28 sessions: 21 identical, 5 left out, 2 failed                                              |
| a second set, on Linux  | `e9f8194` | 14 sessions: 10 identical, 1 left out, 3 failed                                              |

On Windows the scorer of `secrets2` prints 26: the word "chocolate" of one password is part of
the name Chocolatey in the machine's `PATH`.

Later builds fix what these runs found. No sealed set has measured them.
