# Administrator logins

**One request can be enough:** a login with an administrator's default password. A web firewall does not refuse it and nothing is blocked, because nothing in such a request is wrong. A public recording of an ARTEX attack shows the same after 33 seconds, before a web firewall would have refused its first request.

No rule stops this. These three steps do. Start with step 1 today.

## 1. No default passwords

1. List everything with a login page: websites, databases, printers, cameras, switches, medical and building systems, the servers' own management ports. Do not forget test systems.
2. Look up the first password of each product in its manual and **try it yourself**. Does it work? Change it now, and end all open sessions.
3. Delete or switch off accounts that came with the product: `admin`, `test`, `demo`, `guest`.
4. One account for each person. Nobody shares the administrator account.
5. New systems get their own password **before** they are connected to a network.

Did a default password work on a system that strangers can reach? Treat the system as broken into: look at what the account did, and change the secrets stored there.

Medical devices and industrial control: ask the manufacturer first. If the password cannot be changed, put the device into a closed network.

## 2. A second factor for administrators

- Best: security keys or passkeys. A stolen password alone is then useless, and a false login page gets nothing. An app with a code is second best. SMS is better than nothing.
- First administrators, VPN and e-mail, then everybody.
- The product has no second factor: let people reach its login page only through a VPN or a login proxy that asks for one.
- Two emergency accounts, with their keys in a safe and an alert on every use.
- Limit wrong passwords for each **account**, not only for each address.

## 3. Administration pages only from the inside network

First look who uses these pages today. Every address in this list that is not yours needs an answer:

```
zcat -f /var/log/nginx/access.log* | awk '$7 ~ /^\/(admin|administrator|wp-admin|wp-login|manager|console)/ { print $1, $9 }' | sort | uniq -c | sort -rn | head -40
```

Then close them: **`docs/close-admin-access.md`** has the settings for nginx and for the web firewall, and the test. If visitors and administrators log in at the same address, as in our test shop, closing the page does not help. Then use steps 1 and 2, and the rule for administrator accounts on that page.

## 4. Tell the rules where people log in

The rules know only a few common addresses. Make one login with a wrong and one with the right password, and look at the two lines:

```
grep '"method":"POST"' /var/log/nginx/ai.json.log | grep -oE '"(uri|status|content_type|sec_fetch_mode|accept_language|sec_ch_ua)":("[^"]*"|[0-9]+)' | tail -12
```

The two answers say which list in `tools/build_sigma.py` your address belongs to:

| Right password | Wrong password | List |
|---|---|---|
| 200, 201 or 204 | 401 or 403 | `LOGIN_API` |
| The same, but the address is also an ordinary page | 401 or 403 | `LOGIN_PAGE`. Only requests with JSON count |
| 302 or 303 | 200 | `LOGIN_FORM`. Compares only the **end** of the address |
| 200, at an address where programs fetch a token, such as `/oauth/token` | 400 or 401 | `LOGIN_TOKEN`. Here only a program with the name of a browser gives an alert |
| The same `status` for both | | **None.** The rules cannot see the difference, and every wrong password would give an alert |

**Until you do this, a form login at `/login` gives no alert.** Only `wp-login.php` of WordPress is in the list for forms.

Write into `USERS` the addresses that answer with a list of users. Then build the rules and load them again (`docs/install-wazuh5.md` or `docs/install-splunk.md`):

```
python3 tools/build_sigma.py
python3 tools/build_wazuh5.py
python3 tools/build_splunk.py
```

**Write every address as your log shows it.** Capital letters do not matter: `/API/Login` and `/api/login` are the same for the rules in Wazuh and in Splunk.

| Alert | Level | What it needs |
|---|---|---|
| Successful login by a program that calls itself a browser | Medium | The log has the three fields `sec_fetch_mode`, `accept_language` and `sec_ch_ua` |
| Successful login by a script client | Low, not for handling alone | Client name, path and status |
| Program read a list of users | Medium | Client name, path and status. For programs with the name of a browser also the three fields |
| Successful login and attack signals from one address, within 30 minutes | High | A login, and one of these: a decoy, a report by fail2ban, or five refused requests of the web firewall |

- **The log lacks one of the three fields:** the first alert never comes. The others still work.
- **A proxy or content network in front of nginx removes these headers:** every person looks like a program, and every login gives an alert. Test it: log in with your own browser. `accept_language` must not be empty, and not just `*`.
- **Plain HTTP:** browsers send at most `Accept-Language` there. In our test Chrome, Firefox and WebKit did, but a browser that a program controlled did not. Do not use the first alert for a site without HTTPS.
- **PowerShell, and programs with `(compatible;` in their name,** are not in the first alert, because they say who they are. They are in the second one.
- **Programs with Node or Deno** send `Accept-Language: *` by themselves, also with a false browser name (measured with Node 24.17 and Deno 2.1.4). So exactly this value, without `sec_ch_ua`, counts as a program. An honest visitor with such a program gives the alert too.
- **A browser without a window** (`HeadlessChrome`) sends all three fields like a person. Its name counts as a program, so its login gives the first alert. Your own automatic tests do this too: exclude their address.
- **Phone apps (`okhttp`) and programs that fetch a token** (`/auth/token`, `/oauth/token`, `/oauth2/token`) give no alert of their own, on purpose. They log in all day, and an alert for each login would hide the others. **Their logins still count for the fourth alert:** a login and attack signals from one address. Do many phones share one address? Then five refused requests of one of them are enough for this alert. And three requests in 15 minutes that change something, from `curl`, Python or a similar program, raise the alarm "Scripting client", at every address. `okhttp` is not in this alarm.
- **An address that you did not write into step 4 is not watched.** Write all addresses into it where somebody can get a login or a token.
- **An attacker who uses a real browser, or a program that looks exactly like one, is not seen** by the first three alerts. No rule replaces steps 1 to 3.

The log of nginx has no account names. To find the account, open the log of the application at the same second.
