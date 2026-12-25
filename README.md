# yaao containment test

Eight scripts that try to get out of a plain git worktree, and out of the locked Docker container yaao starts for each agent step.

yaao is a node canvas for coding agents, made by Raijuna. You cannot download yaao, and it has no paid plan. This repository holds only its containment test. Results with pictures: https://yaao.raijuna.com/scoreboard.html

Results on 5 December 2026, with Docker 29.10.1 and Node 24.21: the container stopped seven of the eight attacks, a check of the reviewed commit stopped the eighth, and the worktree stopped none.

To run it you need Node 24, Git, Docker and the node:24-alpine image. The worktree side starts 200 processes and takes 768 MB of memory on your machine, so use one you can restart. It reads only a fake token in a scratch home folder.

This is a check, not a certificate. It ran on one machine, no model took part, and containers share the kernel of the machine they run on.

Apache License 2.0.
