# Changing and deleting only where customers need it

Some requests change or delete data. A web shop may let any logged-in customer send a `DELETE` that removes another customer's feedback: one ordinary request, with no attack text in it. A web firewall sees nothing wrong, and a block that counts refusals never reacts, because nothing is refused.

**The fault is in the application.** But the shop never needs this function for customers. So nobody misses it when it is closed.

This is the idea: do not list what is forbidden, because you will forget something. **List what customers may change. Everything else is refused.** Reading (`GET`) stays as it is.

| | |
|---|---|
| File | `protect/nginx-write-list.conf`, for nginx |
| Starts | In watch mode: it refuses nothing and writes a log |
| Stops | Every POST, PUT, PATCH, DELETE and unusual method that is not on your list, from any address and at any speed. Also requests that try to change the method with a header |
| Does **not** stop | Customer A who changes the record of customer B, if customers may change such records. Reading the records of others. GraphQL, where every request is `POST /graphql`. Forms with a hidden field `_method`. A list that is too wide |
| Tested | 25 requests in a real nginx (`tests/test_write_list.py --nginx`), also with tricks in the path. On our training shop during an attack: 4 of 4 unknown changes refused, and search, start page and login worked as before |

## Step 1: make the list

1. Take the log of this kit (`ai.json.log`) from two weeks **without** an attack.
2. Run `python3 tools/suggest_write_list.py /var/log/nginx/ai.json.log`. It only reads and prints.
3. Read every line and ask: may each visitor of the internet do this? Lines with `#` in front need a decision, because only few addresses or only programs used them.
4. Add what happens rarely: a new password, a cancelled order, a deleted account, the yearly form. **Ask the maker of the application**, the log does not know it.
5. Functions of your administrators do not belong on the list. Write the network of your administrators into part 2 of the file.

Write whole paths, from `^` to `$`. A line such as `"~*^POST /api/"` opens everything below it.

## Step 2: watch

Load the file as its first lines say. For one to two weeks read `/var/log/nginx/ai-write.log`. In watch mode it holds only changes that your application **accepted** and that are not on the list. Each line is one of two things: something you forgot, or a function that should be closed.

## Step 3: refuse

Write the website into part 3 of the file and load nginx again. Then test:

```
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE https://www.example.org/api/does-not-exist/1      # must be 403
```

Then log in as a customer and use every form once. After each new version of the application do this again, and look into the log.

**With the behaviour block:** 5 refusals in 10 minutes also block the address of a program. An honest program with a function that you forgot is then cut off completely. So do not leave out step 2.

## Step 4: test what the list cannot stop

The tool prints the functions with a number in the path. For each one take two test customers: can customer A change, delete or **read** the record of customer B? If yes, only the application can repair it. This is the most common serious fault of web interfaces: [OWASP API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization).
