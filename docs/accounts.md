# See which account reads the records of others

An ordinary customer logs in with a valid password. Then the program changes the number in the address: `/api/orders/5011`, `/api/orders/5012`, and so on. If your application does not check the owner of each record, it gives everything away. The web log shows only answers with 200, and no rule sees an attack.

**If the application does not check the owner, it answers a read and a `DELETE` of another customer's record with 200.** Nothing in such a request looks wrong. This page shows which account is doing it.

**Close the gap first.** The application must ask for each record: does it belong to this account? Nothing on this page replaces that check.

## Why we count for each account, and never for each address

An attacker can change the address with almost every step and send only a few requests from each. Then alarms that count for one address stay silent. In our lab an AI agent did this with four addresses, and the login was always the same. So the account ties these requests together.

There are three ways to see it:

| | Needs a change of the application | Finds |
|---|---|---|
| **Owner check** (`owner-check.md`) | **No** | Every request for a record of somebody else on the paths that you name. It can also **refuse** the request, and it fills both fields of this page by itself |
| **Decoy record numbers** (`decoys.md`, part 3) | **No** | Everybody who counts through the numbers and meets a decoy. The first request raises a high alert, from any address and with any method |
| **The account in the log** (this page) | Two header lines | One account that is refused at the records of others, or that reads very many records |

Begin with the decoy numbers. Then name your most important records for the owner check.

## 1. Two header lines in your application

| Header of the answer | When | Value |
|---|---|---|
| `X-Kit-Account` | With every answer that holds a record of a person or a customer | A keyed hash of the login, see below |
| `X-Kit-Deny` | When the record belongs to **another** account | `owner` |

Put both lines into the place that checks the owner. If you have no such place yet, this is a good moment to build one.

**A keyed hash, not the name and not the e-mail address.** Everybody who can read the log could read the names otherwise. A hash without a key is no protection: somebody can calculate it for every known e-mail address. The key is a long random text that only the application knows.

```python
import hashlib, hmac
def kit_account(login):                      # KEY: 32 random bytes from your secret store
    return hmac.new(KEY, login.strip().lower().encode(), hashlib.sha256).hexdigest()[:24]
```

nginx takes only 16 to 64 letters, digits, `-` and `_`, with at least one digit. Anything else is left out. So an e-mail address never reaches the log. It is still personal data: your application can tell whose hash it is. Ask your data protection officer how long you may keep the log.

- **Do not send the headers for employees** who may see all records, and not for programs of your partners. Or put their hash into the list in the Splunk search.
- **Do not send `X-Kit-Account` with public pages,** for example articles. Somebody who looks at 100 articles is a customer, not an attacker.
- **You can begin without refusing anybody.** Send `X-Kit-Deny: owner` and still give the record out. The alerts then show where the gap is, and whom a strict check would hit.
- **If the check is missing at one address, no header comes from there.** That is the weak point of this page, and the reason for the decoy numbers.

## 2. nginx

`protect/nginx-ai-agents.conf` and `protect/waf/waf-log.conf` write the two values into the fields `acct` and `deny`, and hide both headers from the visitor. Copy both files, then `nginx -t` and reload.

nginx reads them from the **answer** of the application. A visitor who sends a header with the same name changes nothing (tested).

**Check that the visitor cannot see them.** nginx does not pass our `proxy_hide_header` lines on to a `server` or `location` that has a line of this kind itself. Then repeat the two lines there.

```
curl -sI -H "Cookie: YOUR-SESSION" https://YOUR-SITE/api/orders/YOUR-NUMBER | grep -i x-kit      # must show nothing
tail -1 /var/log/nginx/ai.json.log | grep -o '"acct":"[^"]*","deny":"[^"]*"'                    must show your hash
```

**Two nginx in a row,** for example the web firewall of this kit in front of your own nginx: only the first one behind the application sees the headers. Send the log of that one, or let it pass the headers on (`proxy_pass_header`) and hide them only in the outer one.

## 3. The alerts

| Alert | Level | Splunk | Wazuh |
|---|---|---|---|
| Account asked for a record of somebody else | low | - | Yes, one finding for each request |
| Account tried to change or delete a record of somebody else (`DELETE`, `PUT`, `PATCH`) | medium | Yes, the first request | Yes, the first request |
| One account asked for 3+ different records of somebody else in 24 hours | medium | Yes | **Only if you ask for it:** `install_wazuh5.py ... --account-alarm`. It needs one more place for a monitor |
| One account read 100+ different records or changed 10+ in 24 hours | medium | Yes | **Missing.** See below |

`/orders/5`, `/orders/5/items` and `/orders/5/invoice` count as one record: the path is cut behind its last part with a digit.

**Missing in Wazuh:** an alarm for an account that reads very many records and is never refused. It would have to look at every request of 24 hours again and again, and it needs one more place for a monitor. All ten places are in use. You can look by hand: filter `wazuh-events-v5-security*` for `user.hash`, and count the different values of `url.path` for each account.

**The numbers 100 and 10 are only start values.** Run the search by hand without the last limit, look at your busiest customer, and take five times that number.

## 4. Not seen

- Records in a parameter (`?id=5012`) or in the body of a request count for `X-Kit-Deny`, but not as different records.
- One account that reads two records a day. Only a decoy number can meet it.
- An attacker who makes many accounts.
- A list that gives out all records with one request. Limit the length of your lists.

## What is tested

Real nginx and a small test application of our own: right values, false values, a visitor who sends the headers himself, hidden headers. The owner check fills the same fields, tested with a training shop too. The alarm `--account-alarm` was calculated by a real indexer of Wazuh 5.0.0: three refused records from three addresses raise it, two records with four requests do not. The Splunk searches found the right accounts in a real Splunk 10.9.0.3, with made events. **How often honest customers raise these alerts depends on your application:** watch them for some weeks before you act on a single one.
