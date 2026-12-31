# Stop web services from starting programs

**This is the second wall. It does not cut off a scan or an SQL injection.** It helps when an attacker has found a hole that lets him run commands on your server. Then Linux itself refuses `sh`, `curl`, `python3` and every program that he uploads. A web server does not need a shell.

In two public ARTEX recordings (938 and 790 requests) **no request tried to start a program on the server, so this layer would have blocked none of them.** Such tools normally run their shell commands on the attacker's computer.

It needs **systemd 248 or newer** (`systemctl --version`), for example Debian 12, Ubuntu 22.04 or Red Hat 9. We tested Debian 12 and 13, Ubuntu 24.04 and Rocky Linux 9 in containers, and Rocky Linux 9 with SELinux in a virtual machine. **Older versions ignore the most important line.** `systemctl` reports success, and only the journal names the unknown line.

| File in `protect/no-shell` | For |
|---|---|
| `nginx.conf` | nginx |
| `php-fpm.conf` | PHP-FPM |
| `python-service.conf`, `node-service.conf` | Your own service behind nginx |

## Switch it on

Do this on a test server first, then at a quiet time. The restart took less than a second in our lab, and the lines below then watch the service for 5 seconds. nginx cuts off downloads that are still running after 5 seconds.

**1. Look what the service starts today.** The script only reads.

```
python3 tools/check_service_programs.py php8.4-fpm --code /var/www/html
```

If it says that the audit log knows nothing, install `auditd`, enter the line that the script shows, and wait one or two weeks. Include the end of a month if you have monthly jobs. `--watch 60` looks for an hour without `auditd`, but it misses many short programs: in our test it saw 68 of 100 short shells and 21 of 100 `id` commands.

**2. Copy the file and change every line marked CHANGE-ME.** Use the paths that the script printed. Name each upload folder and each log folder two times: in `ReadWritePaths` and in `NoExecPaths`. Leave the two `IPAddress` lines switched off for now.

```
mkdir -p /etc/systemd/system/nginx.service.d
cp protect/no-shell/nginx.conf /etc/systemd/system/nginx.service.d/90-no-shell.conf
systemctl daemon-reload; systemd-analyze verify nginx.service
```

If the last command prints `Unknown key name`, stop: your systemd is too old. If not, restart with these lines, in `bash` as root. **If the service does not start, or stops or restarts within 5 seconds, they take the file away again and start the service without it:**

```
S=nginx; F=/etc/systemd/system/$S.service.d/90-no-shell
runs() { systemctl restart $S && sleep 5 && systemctl -q is-active $S && [ "$(systemctl show -P NRestarts $S)" = 0 ]; }
systemctl daemon-reload; runs || { mv $F.conf $F.off; systemctl daemon-reload; systemctl reset-failed $S; systemctl restart $S; echo "NOT switched on: read journalctl -u $S"; }
```

The 5 seconds are important for Python and Node: systemd says "started" as soon as the program runs, also if it stops a moment later. **The lines do not notice an error after these 5 seconds.**

**3. Do nginx and PHP together.** They usually run as the same user. If only one is protected, an attacker can go through the other one. This is also true for cron jobs of this user.

**4. Check that it really works.** Do this after every big update too: a new PHP version has a new service name, and then the file no longer applies.

```
python3 tools/check_service_programs.py nginx --after
```

**5. Test your website:** login, upload, e-mail, PDF, pictures. The lines in step 2 notice only a service that stops in the first 5 seconds. They do not notice a function that fails later.

**6. After some days without problems, switch on the address filter** for PHP, Python and Node: delete the `#` in front of the two `IPAddress` lines, with your own addresses, and restart as in step 2. The script from step 1 lists the computers that the service is connected to. **A forgotten database is cut off, and the restart still succeeds.** The filter works in both directions: also add the load balancer, the monitoring server and this server's own addresses. Then repeat steps 4 and 5.

## Undo it, in one command

```
mv /etc/systemd/system/nginx.service.d/90-no-shell.conf /etc/systemd/system/nginx.service.d/90-no-shell.off && systemctl daemon-reload && systemctl reset-failed nginx && systemctl restart nginx
```

Your changes stay in the `.off` file. If the service does not start, `systemctl status` shows why:

| Message | Reason |
|---|---|
| `status=226/NAMESPACE` | A folder in the file does not exist on this server |
| `status=203/EXEC` | The program of the service is missing in `ExecPaths`. If `ExecStart` is a script or `npm`, write the real program there (`node app.js`, `venv/bin/gunicorn ...`). **Do not allow `/bin/sh`, and do not put `+` in front of `ExecStart`** |
| `failed to map segment` | A library folder is missing in `ExecPaths` |
| `Read-only file system` | A folder that the service writes to, often a log folder, is missing in `ReadWritePaths` and `NoExecPaths` |
| `Failed at step EXEC spawning /bin/kill` at a reload | The unit has its own `ExecReload` line. Use the two example lines in our file |

## What breaks, and what to do

| Function | Better way |
|---|---|
| **Database on another server** (step 6) | Every page waits until the connection times out. Add its address to `IPAddressAllow`. The check in step 4 finds only our forgotten example address, not a missing one |
| Load balancer or monitoring on another computer, a website that calls its own public address (step 6) | The filter works in both directions. Add these addresses too |
| PHP `mail()` | It always needs a shell. Let the application send by SMTP to `localhost` or to your mail server |
| ImageMagick through `exec("convert ...")` | Use the PHP extension `imagick`. It needs no extra program |
| Outside services: payment, captcha, maps, mail, login server, DNS (step 6) | Add their addresses to `IPAddressAllow`. If the addresses change often, delete the two `IPAddress` lines and filter on your firewall |
| Updates and plugins through the website (WordPress) | The code folder is read-only now. Update from the command line. This also stops an attacker who wants to store a web shell |
| **A disk or network share that is mounted while the service runs** | It is invisible to the service. Uploads go to the local disk under it, without an error. The line `RequiresMountsFor` starts the service after the share. If you mount a share later, restart the service. For shares that appear only on demand (automount): delete `MountFlags=private` and mount the share with `noexec`. Then test one upload |
| Removing a disk or network folder while the service runs | It stays busy until you restart the service |
| Deploy scripts that delete the upload folder and make it again | Empty the folder instead, or restart the service afterwards |
| Other programs that read files of the service in `/tmp`, for example a virus scanner that gets a path | The service has its own `/tmp`. Use a folder that both can read |
| Reload of PHP after its program file was replaced | PHP stops. After an update use `restart`, not `reload`. A normal package update restarts PHP by itself and worked in our test |
| Python `multiprocessing` with spawn, `uvicorn --workers`, Node `cluster` | Delete the lock lines in the file. Shells stay blocked, but the service can start Python or Node again |

**Allow exactly one program:** add `ExecPaths=/usr/bin/convert`. The application must start it without a shell: PHP `proc_open()` with a list, Python `subprocess.run()` with a list, Node `execFile()`. **Do not allow `/bin/sh`.** If you must, `curl`, `python3` and uploaded programs stay blocked, but the attacker has a shell with its built-in commands.

## What it does not stop

- **The hole itself.** The attacker can still run PHP, Python or Node code **inside** the service, and SQL injection works as before. Repair the hole.
- **Reading** every file that the service may read, including its database password.
- **The database.** It is reachable, because the website needs it. Give the website a database user with few rights, and protect a database that can start programs in the same way.
- **Network requests from inside the service** to the addresses in `IPAddressAllow`. nginx has no address filter here: use `protect/nftables-egress.nft`.
- **PHP files in the upload folder**, if nginx gives them to PHP. The alert "New script in a web folder" names such a file. Add this line to your nginx site, **above** the place that hands files to PHP: `location ~* /uploads/.*\.(?:php[0-9]?|phtml|phar)(?:/|$) { return 403; }`. It works for every folder with this name, also `/wp-content/uploads/`. Test it: put a file `test.php` there, and it must answer 403
- **Containers.** Docker and Kubernetes do not read these files. If systemd runs in a container without the right to mount, it ignores the protection and shows no error. Step 4 finds this.

## Four alerts for a service that is taken over

These alerts work with and without the files of this page. Falco sees the start of the program or the new file, and the rules look only at **who** did it, not at the style of the command. So a person with a script is found too.

| Alert | Level | Before you switch it on |
|---|---|---|
| A database service started a shell | high | Put the archive and backup commands of your database into `JOBS_DATABASE` and `JOBS_ARCHIVE` |
| A web or AI service started a shell or a network tool | medium | Watch for a week. Then put the ordinary commands of your application into `JOBS_SERVICE` |
| Program started by a service read the environment, where the keys are | high | Nothing. A program for monitoring of your own: `aisoc_environment_readers` in `protect/falco-ai-agents.yaml` |
| New script in a web folder | high | Is your website outside the usual folders? Add its folder to `WEB_FOLDERS`. Put the cache of your PHP system into `SCRIPT_FOLDERS` |

The lists with capital letters stand in `tools/build_sigma.py`. After a change, build again: `python3 tools/build_sigma.py && python3 tools/build_splunk.py && python3 tools/build_wazuh5.py`. An application or account of your own needs a line in `rules/ai-services.yaml` (list `applications`) or in `aisoc_service_accounts` in the Falco file.

**Not seen:** a Node or Java application that runs as root, as in many containers. These two programs do a lot of honest work as root, so the rules look only at the accounts of services. Let your containers run with an account of their own: `python3 tools/check_containers.py` names those that do not.

**Ordinary work that raises them:** updates and plugins through WordPress (also at night, without a person), Tomcat that unpacks a new release, pictures and PDF files made by other programs, a new server that joins a Galera cluster. How often this happens is different on each website, so watch for a week first. Numbers: `docs/results.md`, "A service is taken over".

A blocked attempt is a very good alarm. PHP writes `Unable to execute`, `posix_spawn() failed: Permission denied` or `Could not execute mail delivery program` into the log. On a protected server, search for these words.

## What we tested

`python3 tests/test_no_shell.py` (docker, 2.5 GB of free memory). Small harmless websites behind a real nginx, PHP-FPM, gunicorn and Node try forbidden things, without and with our files.

| Test | Debian 13 (systemd 257) | Debian 12 (systemd 252) |
|---|---|---|
| 23 program starts and 9 other forbidden actions (change the code, reach another server, a program only in memory) | 32 of 32 worked without our files, 0 of 32 with them | the same |
| 150 page views and 3 uploads of 1 MB | all correct | all correct |
| Restart with our files | 0.2 to 0.5 seconds | 0.3 to 0.6 seconds |
| First step without the address filter | only the connection to another server still works | the same |
| Log folder forgotten in the nginx file | the restart lines went back by themselves, the page answered after 0.8 seconds | after 0.6 seconds |
| Folder forgotten in the Node file: the service starts and stops 0.7 seconds later, once or again and again | the restart lines went back by themselves, the page answered | the same |
| nginx unit in the style of nginx.org, one visitor with a slow download | restart took 5.6 seconds. Without our two time limit lines it was 91.7 seconds (measured once, on Debian 12) | 5.7 seconds |
| Example address or a wrong path in the lock line left in the file | the check in step 4 says NOT ON | the same |
| Uploads on another disk that is not mounted yet | the service starts after the disk, the file is on the disk | the same |
| Undo command from this page | everything as before | the same |

On Ubuntu 24.04 (systemd 255) an older form of these files gave the same 32 to 0. On Rocky Linux 9 (without SELinux) we tested nginx and PHP: a shell and three uploaded programs were stopped. nginx cannot start programs by itself. Its one attempt was made by entering its view of the disk as its user.

**With SELinux enforcing** (Rocky Linux 9.8 in a virtual machine, nginx and PHP-FPM with our two files): the page, an upload and a reload worked. Without our files PHP could start `sh`, `python3` and `curl`, although SELinux was active. With them it could start none of the three. SELinux itself already stopped uploaded programs in `/tmp` and in the upload folder. Both services kept their SELinux type `httpd_t`.

On ARM, with a network share, for Python and Node services with SELinux, or with a large application such as WordPress or Nextcloud: do all six steps on a test server first.
