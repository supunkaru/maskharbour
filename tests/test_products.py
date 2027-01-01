"""Events in the shape each product really sends. Names must be hidden and the attack must still be seen.

The layouts follow vendor documentation. They were written by hand, not captured from live systems.
"""
# ruff: noqa: E501, E731

import json

import pytest

from maskharbour import rules

U=["sarah.nguyen","liam.obrien","priya.sharma"]
A="185.220.101.4"
J=lambda o:json.dumps(o,ensure_ascii=False)
def spray(bad,good): return [bad(u) for u in U]+[good(U[2])]
S={
"wazuh4 sshd":spray(lambda u:J({"timestamp":"2026-12-30T02:14:07.000+0000","rule":{"level":5,"description":"sshd: authentication failed.","id":"5760","mitre":{"id":["T1110.001"]},"groups":["syslog","sshd","authentication_failed"]},"agent":{"id":"001","name":"FIN-WEB01","ip":"10.0.0.5"},"manager":{"name":"wazuh-mgr"},"full_log":f"Dec 30 02:14:07 FIN-WEB01 sshd[811]: Failed password for {u} from {A} port 50122 ssh2","data":{"srcip":A,"dstuser":u},"location":"/var/log/auth.log"}),
  lambda u:J({"rule":{"level":3,"description":"sshd: authentication success.","groups":["authentication_success"]},"agent":{"id":"001","name":"FIN-WEB01","ip":"10.0.0.5"},"full_log":f"Dec 30 02:14:15 FIN-WEB01 sshd[811]: Accepted password for {u} from {A} port 50129 ssh2","data":{"srcip":A,"dstuser":u}})),
"wazuh4 windows":spray(lambda u:J({"agent":{"id":"002","name":"FIN-PC7","ip":"10.0.0.7"},"data":{"win":{"system":{"eventID":"4625","computer":"FIN-PC7.corp.local","channel":"Security"},"eventdata":{"targetUserName":u,"targetDomainName":"CORP","ipAddress":A,"logonType":"3"}}},"rule":{"level":5,"description":"Logon Failure - Unknown user or bad password"}}),
  lambda u:J({"agent":{"id":"002","name":"FIN-PC7","ip":"10.0.0.7"},"data":{"win":{"system":{"eventID":"4624","computer":"FIN-PC7.corp.local"},"eventdata":{"targetUserName":u,"ipAddress":A}}},"rule":{"level":3,"description":"Windows Logon Success"}})),
"elastic ecs ssh":spray(lambda u:J({"@timestamp":"2026-12-30T02:14:07Z","host":{"name":"fin-web01","ip":["10.0.0.5"]},"event":{"category":["authentication"],"outcome":"failure","action":"ssh_login"},"user":{"name":u},"source":{"ip":A,"port":50122},"message":"x"}),
  lambda u:J({"@timestamp":"2026-12-30T02:14:15Z","host":{"name":"fin-web01","ip":["10.0.0.5"]},"event":{"category":["authentication"],"outcome":"success"},"user":{"name":u},"source":{"ip":A}})),
"winlogbeat":spray(lambda u:J({"agent":{"name":"FIN-PC7"},"event":{"code":"4625","outcome":"failure"},"winlog":{"event_id":4625,"computer_name":"FIN-PC7.corp.local","event_data":{"TargetUserName":u,"IpAddress":A}},"source":{"ip":A}}),
  lambda u:J({"agent":{"name":"FIN-PC7"},"winlog":{"event_id":4624,"computer_name":"FIN-PC7.corp.local","event_data":{"TargetUserName":u,"IpAddress":A}}})),
"splunk wineventlog":spray(lambda u:f"12/30/2026 02:14:07 AM LogName=Security EventCode=4625 EventType=0 ComputerName=FIN-DC01.corp.local TaskCategory=Logon Message=An account failed to log on. Account For Which Logon Failed: Security ID: S-1-0-0 Account Name: {u} Account Domain: CORP Workstation Name: FIN-PC7 Source Network Address: {A} Source Port: 50122",
  lambda u:f"12/30/2026 02:15:07 AM LogName=Security EventCode=4624 ComputerName=FIN-DC01.corp.local Message=An account was successfully logged on. New Logon: Account Name: {u} Account Domain: CORP Source Network Address: {A}"),
"splunk xml":spray(lambda u:f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><Computer>FIN-DC01.corp.local</Computer></System><EventData><Data Name='TargetUserName'>{u}</Data><Data Name='IpAddress'>{A}</Data></EventData></Event>",
  lambda u:f"<Event><System><EventID>4624</EventID><Computer>FIN-DC01.corp.local</Computer></System><EventData><Data Name='TargetUserName'>{u}</Data><Data Name='IpAddress'>{A}</Data></EventData></Event>"),
"sentinel SecurityEvent":spray(lambda u:J({"TimeGenerated":"2026-12-30T02:14:07Z","Account":f"CORP\\{u}","Computer":"FIN-DC01.corp.local","EventID":4625,"Activity":"4625 - An account failed to log on.","IpAddress":A,"TargetUserName":u}),
  lambda u:J({"Account":f"CORP\\{u}","Computer":"FIN-DC01.corp.local","EventID":4624,"IpAddress":A,"TargetUserName":u})),
"sentinel SigninLogs":spray(lambda u:J({"TimeGenerated":"2026-12-30T02:14:07Z","OperationName":"Sign-in activity","ResultType":"50126","ResultDescription":"Invalid username or password","Identity":u.replace("."," ").title(),"UserDisplayName":u.replace("."," ").title(),"UserPrincipalName":u+"@corp.example","IPAddress":A,"DeviceDetail":"{\"displayName\":\"FIN-PC7\"}"}),
  lambda u:J({"ResultType":"0","UserDisplayName":u.replace("."," ").title(),"UserPrincipalName":u+"@corp.example","IPAddress":A})),
"sentinel Syslog":spray(lambda u:J({"Computer":"fin-web01","HostName":"fin-web01","HostIP":"10.0.0.5","ProcessName":"sshd","SyslogMessage":f"Failed password for {u} from {A} port 50122 ssh2"}),
  lambda u:J({"Computer":"fin-web01","HostIP":"10.0.0.5","ProcessName":"sshd","SyslogMessage":f"Accepted password for {u} from {A} port 1 ssh2"})),
"sentinel AzureActivity":[J({"TimeGenerated":"2026-12-30T02:14:07Z","OperationNameValue":"MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE","ActivityStatusValue":"Success","Caller":"sarah.nguyen@corp.example","CallerIpAddress":A,"ResourceGroup":"rg-payroll"})],
"syslog cisco asa":spray(lambda u:f"<166>Dec 30 2026 02:14:07 FIN-FW01 : %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : local database : user = {u} : user IP = {A}",
  lambda u:f"<166>Dec 30 2026 02:14:17 FIN-FW01 : %ASA-6-113012: AAA user authentication Successful : local database : user = {u} : user IP = {A}"),
"syslog fortigate":spray(lambda u:f'<189>date=2026-12-30 time=02:14:07 devname="FIN-FG01" devid="FG100E4Q17000001" logid="0101039426" type="event" subtype="vpn" level="alert" action="ssl-login-fail" tunneltype="ssl-web" remip={A} user="{u}" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"',
  lambda u:f'<189>date=2026-12-30 time=02:14:27 devname="FIN-FG01" type="event" subtype="vpn" action="tunnel-up" remip={A} user="{u}" msg="SSL tunnel established"'),
"syslog palo alto":spray(lambda u:f"<14>Dec 30 02:14:07 FIN-PA01 1,2026/12/30 02:14:07,001801000001,SYSTEM,globalprotect,0,2026/12/30 02:14:07,,globalprotectportal-auth-fail,,0,0,general,informational,\"GlobalProtect portal user authentication failed. Login from: {A}, Source region: DE, User name: {u}, Auth type: profile.\"",
  lambda u:f"<14>Dec 30 02:14:09 FIN-PA01 1,2026/12/30,001801000001,SYSTEM,globalprotect,0,,,globalprotectportal-auth-succ,,,,,,\"GlobalProtect portal user authentication succeeded. Login from: {A}, User name: {u}, Auth type: profile.\""),
"syslog rfc5424":spray(lambda u:f"<38>1 2026-12-30T02:14:07.003Z fin-web01.corp.local sshd 811 - - Failed password for invalid user {u} from {A} port 5 ssh2",
  lambda u:f"<38>1 2026-12-30T02:14:17.003Z fin-web01.corp.local sshd 811 - - Accepted password for {u} from {A} port 5 ssh2"),
"fluentbit http":spray(lambda u:J({"date":1.7,"log":f"Dec 30 02:14:07 fin-web01 sshd[8]: Failed password for {u} from {A} port 5 ssh2","kubernetes":{"pod_name":"auth-7d9","host":"node-fin-3"}}),
  lambda u:J({"log":f"Dec 30 02:14:07 fin-web01 sshd[8]: Accepted password for {u} from {A} port 5 ssh2"})),
"cloudtrail http":spray(lambda u:J({"eventName":"ConsoleLogin","userIdentity":{"type":"IAMUser","userName":u,"accountId":"123456789012"},"sourceIPAddress":A,"errorMessage":"Failed authentication","responseElements":{"ConsoleLogin":"Failure"}}),
  lambda u:J({"eventName":"ConsoleLogin","userIdentity":{"userName":u},"sourceIPAddress":A,"responseElements":{"ConsoleLogin":"Success"}})),
"okta http":spray(lambda u:J({"eventType":"user.session.start","actor":{"alternateId":u+"@corp.example","displayName":u.replace("."," ").title(),"type":"User"},"client":{"ipAddress":A},"outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"}}),
  lambda u:J({"eventType":"user.session.start","actor":{"alternateId":u+"@corp.example","displayName":u.replace("."," ").title()},"client":{"ipAddress":A},"outcome":{"result":"SUCCESS"}})),
"wazuh5 finding":spray(lambda u:J({"@timestamp":"2026-12-30T02:14:07Z","wazuh":{"agent":{"id":"001","name":"FIN-WEB01","host":{"hostname":"FIN-WEB01","ip":["10.0.0.5"]}}},"event":{"original":f"Dec 30 02:14:07 FIN-WEB01 sshd[811]: Failed password for {u} from {A} port 5 ssh2","outcome":"failure"},"user":{"name":u},"source":{"ip":A}}),
  lambda u:J({"wazuh":{"agent":{"id":"001","name":"FIN-WEB01"}},"event":{"original":f"Accepted password for {u} from {A} port 5","outcome":"success"},"user":{"name":u},"source":{"ip":A}})),
"aws arn":[J({"eventName":"PutBucketPolicy","userIdentity":{"arn":"arn:aws:iam::123456789012:user/sarah.nguyen","type":"IAMUser"},"sourceIPAddress":A})],
"sentinel OfficeActivity":[J({"Operation":"FileDownloaded","UserId":"sarah.nguyen@corp.example","ClientIP":A,"OfficeObjectId":"https://corp-my.sharepoint.com/personal/sarah_nguyen_corp_example/Documents/pay.xlsx"})],
"defender logon":[J({"DeviceName":"fin-pc7.corp.local","AccountName":"sarah.nguyen","AccountDomain":"corp","InitiatingProcessAccountName":"liam.obrien","FolderPath":"C:\\Users\\sarah.nguyen\\AppData\\x.exe","LocalIP":"10.0.0.7","RemoteIP":A})],
"elastic process":[J({"host":{"hostname":"FIN-PC7","name":"fin-pc7"},"user":{"name":"sarah.nguyen","domain":"CORP","email":"sarah.nguyen@corp.example"},"process":{"command_line":"powershell -File C:\\Users\\sarah.nguyen\\a.ps1"}})],
"wazuh fim":[J({"syscheck":{"path":"/home/sarah.nguyen/.ssh/authorized_keys","uname_after":"sarah.nguyen","event":"modified"},"agent":{"id":"001","name":"FIN-WEB01"},"location":"syscheck"})],
"auditd":["type=USER_LOGIN msg=audit(1735524847.123:421): pid=811 uid=0 auid=1000 ses=1 msg='op=login acct=\"sarah.nguyen\" exe=\"/usr/sbin/sshd\" hostname=185.220.101.4 addr=185.220.101.4 terminal=ssh res=failed'"],
"cef":["<134>Dec 30 02:14:07 FIN-FW01 CEF:0|Fortinet|FortiGate|7.0|1|login|5|src=185.220.101.4 dhost=FIN-SRV02 dst=10.0.0.9 suser=sarah.nguyen duser=liam.obrien act=blocked"],
"checkpoint leef":["<134>Dec 30 02:14:07 FIN-FW01 LEEF:1.0|Check Point|VPN|1.0|Login|src=185.220.101.4\tusrName=sarah.nguyen\tidentHostName=FIN-PC7"],
}
NAMES = ["sarah", "nguyen", "liam", "obrien", "priya", "sharma", "fin-", "node-fin", "10.0.0.", "wazuh-mgr"]


@pytest.mark.parametrize("product", S)
def test_product_events(product, tmp_path):
    from maskharbour.config import Settings
    from maskharbour.engine import Shield

    shield = Shield(Settings(data_dir=tmp_path, internal_domains=["corp.local", "corp.example"]))
    with shield.vault.case(None, "x") as case:
        masked, _ = shield._mask(case, "\n".join(S[product]))
    assert [n for n in NAMES if n in masked.lower()] == []
    found = {f["title"]: f for f in rules.findings(masked)}
    if len(S[product]) == 4:
        assert {"Sign-in worked after repeated failures", "Password spray"} <= set(found)
        assert "3 accounts from 185.220.101.4" in found["Password spray"]["detail"]
