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
