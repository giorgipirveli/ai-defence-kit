# How to report a fault or a security problem

## Report it in private, if an attacker could use it

- A way around a rule, a filter or a block of this kit
- A way for a visitor to hide an alert, or to raise a false one with his own text
- A hole in one of our programs, for example in the installer, `ai-block`, the block keeper, the session guard or the watchdog
- A rule or a setting that makes a server slow, stops it, or locks an administrator out
- A password, a private address or the name of a person in the package
- A package whose checksum or signature is wrong

**Do not open a public ticket for these points.** Use the private report of GitHub:

1. Open the project page on GitHub and log in.
2. Open the tab **Security**.
3. Click **Report a vulnerability**.

Only the maintainers of the project can read it, and we answer there. There is no e-mail address. Is the button missing? Then open a public ticket with this one sentence: "I want to report a security problem in private." Write nothing else about it.

Tell us:

1. The version: the first line of `sha256sum ai-defence-kit.tar.gz`, or the newest number in `CHANGES.md`.
2. The file and the line, or the name of the rule.
3. What you did, what you expected, and what happened.
4. The versions of Wazuh, Splunk, Suricata, Falco or fail2ban.

**Send no real log files, no passwords and no names of patients, customers or colleagues.** Write an invented example. Is there no way without a real line? Then ask first how to send it.

Test only on your own computers. Never try a way around a rule on a server of somebody else.

## What happens then

- We answer and tell you if we can repeat it. There is no fixed time: this is a small project without a service contract.
- We repair the fault first and write about it afterwards. If the repair takes long, we write a warning with a way to protect yourself.
- We name you in `CHANGES.md` if you want that.

## Report it in public

False alarms, wrong or unclear sentences, a rule that does not load, wishes: open a ticket on the project page. Change addresses, names and accounts in your example first. For documentation, use the addresses `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and names such as `example.org`.

## Which version is supported

Only the newest one gets repairs. `CHANGES.md` says how to update, and how to go back.

## An attack is going on now?

This page is the wrong place, and nobody reads the reports day and night. Go to `protect/playbook.md` and call your own incident team or the CERT of your country.
