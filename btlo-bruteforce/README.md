BTLO: Bruteforce (RDP brute-force log analysis)

Platform: Blue Team Labs Online · Difficulty: Medium · Category: Incident Response
Tools: macOS Terminal (grep, sort, uniq, awk, wc) · Result: 7/7 questions solved

Answers to the challenge questions are partly masked so this doesn't spoil the lab for anyone else. The method is all here.

The scenario

A system administrator noticed a large number of Audit Failure events in a Windows Security log and suspected someone was trying to brute-force their way in over RDP. I got the exported log in three formats (.txt, .csv, .evtx) and had to work out what happened: how many failures, which account was targeted, who was attacking, and from where.

I did the whole investigation from the command line on my Mac. No SIEM, just the raw log.

Investigation
1. How big is this?
bash
grep "Audit Failure" BTLO_Bruteforce_Challenge.txt | wc -l
grep "Audit Failure" BTLO_Bruteforce_Challenge.csv | wc -l

grep keeps only the failure lines and wc -l counts them. Both files returned the same number (3,1xx), so I trusted it. Running the count against a second file was a cheap way to check myself before calling it an answer.

2. What does one event look like?

Before counting fields, I pulled one full event so I could see how Windows labels everything:

bash
grep -m 1 -A 30 "Audit Failure" BTLO_Bruteforce_Challenge.txt

That showed me the key fields:

Field	What it told me
Event ID 4625	Windows code for a failed logon
Logon Type 3	Network logon. Failed RDP attempts often log as Type 3 when Network Level Authentication checks the password before the session starts
Account For Which Logon Failed → Account Name	The account the attacker was guessing
Failure Reason	"Unknown user name or bad password."
Source Network Address / Source Port	Where the attempts came from

One gotcha: each event has two "Account Name" lines. The one under "Subject" is just a dash. The one that matters is under "Account For Which Logon Failed."

3. Which account were they after?
bash
grep "administrator" BTLO_Bruteforce_Challenge.txt | sort | uniq -c

Every single failure targeted the local administrator account. That's the account with the most power on the machine, which is exactly why attackers go for it first.

4. Who was attacking?
bash
grep "Source Network Address" BTLO_Bruteforce_Challenge.txt | sort | uniq -c

sort | uniq -c works like a GROUP BY with a count in SQL. All of the failures came from one external IP (113.161.x.x). Four other lines showed a dash; those belong to other events in the file that have no network address, not to the attack.

I looked the IP up in a public registry. It belongs to a large ISP block registered in Southeast Asia, so the traffic came from outside the company and outside the country.

5. What source ports did the attacker use?
bash
# lowest
grep "Source Port" BTLO_Bruteforce_Challenge.txt | awk '{print $3}' | sort -n | uniq | head -5
# highest
grep "Source Port" BTLO_Bruteforce_Challenge.txt | awk '{print $3}' | sort -n | tail -1

awk '{print $3}' pulls just the port number off each line, and sort -n sorts numerically (without -n, "100" would sort before "59"). The first line of output was a dash from those same four non-attack events, so I took the first real number under it. The range ran from 49xxx up to 65xxx, the high "temporary" port range an attacker's tool uses for outgoing connections.

Mistakes I made (and fixed)
Forgot the filename. My first grep "Audit Failure" | wc -l just hung. With no file, grep waits for you to type input. Ctrl+C, add the filename, done.
Left a quote open. awk '{print$3} | ... dropped me into a pipe quote> prompt. Quotes come in pairs.
Typed the failure reason from memory. I wrote "unknown user name or password" and left out "bad." Logs match exact text, so copy it, don't paraphrase it.
Ticket note
ESCALATED: HIGH. RDP brute force against local administrator account.
3,1xx failed logons (Event ID 4625, "Unknown user name or bad password")
for "administrator", all from one external IP (113.161.x.x, Southeast Asia ISP),
source ports in the 49xxx–65xxx range. Attacker is guessing the admin password.
Log contains failures only, so success is not confirmed.
Recommend: search for 4624 (successful logon) from the same IP for "administrator";
block the source IP; confirm whether RDP (3389) should be exposed to the internet.
What I'd check next on a real network

This log only contains failed logons, so it can't tell me whether the attacker eventually guessed the password. On the job, my next search would be for Event ID 4624 from the same IP. If one exists, this goes from "attempted" to "confirmed break-in" and gets escalated as critical.
