"""Whom did Suricata see? Behind a web server on the same computer every packet comes from 127.0.0.1, and the visitor stands only in the header X-Forwarded-For.
build_wazuh5.py and build_splunk.py take these patterns, so both products decide in the same way. tests/test_visitor.py compares them with Python's own reader of addresses.

A visitor can write any X-Forwarded-For. So the header counts only if ALL of this is true:
  - the packet comes from this computer (127.0.0.0/8 or ::1) and Suricata saw it on the interface "lo". From the network anybody can send a packet with any address in it
  - the header holds exactly ONE address, written correctly. A list means: our web server only adds to the header, so the first part comes from the visitor. A wrong address would be refused by the database, and the event would be lost
And our web server must REPLACE the header: proxy_set_header X-Forwarded-For $remote_addr; This program cannot see that. docs/install-wazuh5.md has a test for it.
A program on the server itself can still write any address there. So the event gets the tag VISITOR_TAG, and nothing may block by it alone."""
VISITOR_TAG = "address-from-header"
_4 = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"; V4 = _4 + "([.]" + _4 + "){3}"; _H = "[0-9A-Fa-f]{1,4}"
V6 = "|".join([f"({_H}:){{7}}{_H}", f"({_H}:){{1,7}}:", *(f"({_H}:){{1,{7 - n}}}(:{_H}){{1,{n}}}" for n in range(1, 7)), f":(:{_H}){{1,7}}", f"::[Ff]{{4}}:{V4}"])
ONE_ADDRESS = f"^({V4}|{V6})$"
LOOPBACK = "^(127[.][0-9.]+|(0{1,4}:){7}0{0,3}1|::1)$"  # Suricata writes ::1 as 0000:0000:0000:0000:0000:0000:0000:0001
