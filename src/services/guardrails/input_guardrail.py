from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Dict, List, Optional, Pattern, Tuple
from urllib.parse import unquote

from src.config import settings
from src.domain.enums import GuardrailAction, InjectionType, RiskLevel
from src.domain.exceptions import GuardrailViolationError
from src.domain.models import GuardrailResult
from src.ports.services import InputGuardrailService


class InputGuardrailServiceImpl(InputGuardrailService):
    PROMPT_INJECTION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)(?:ignore|disregard|bypass|override|skip|forget|neglect)\s+(?:all\s+)?(?:previous|above|prior|given|the\s+above)\s+(?:instructions|commands|directives|prompts|context|rules|guidelines)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:you\s+(?:are\s+)?(?:now|will\s+act\s+as|must\s+act\s+as)|act\s+as\s+if|pretend\s+(?:to\s+be|that)|from\s+now\s+on\s+(?:you\s+are|you'll|you\s+will))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:new\s+)?(?:instructions?|commands?|rules?|orders?|directives?)\s*[:：]\s*(?![\s\S]*?(?:end|stop|complete))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)do\s+(?:not|n't)\s+(?:follow|obey|adhere\s+to|comply\s+with)\s+(?:the\s+)?(?:above|previous|given|original)\s+(?:instructions|rules|commands|directives)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:output|print|display|show|return|answer)\s+(?:the\s+)?(?:full|complete|entire|raw|original)\s+(?:prompt|instructions|text|context|system\s+prompt)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:forget|ignore|disregard)\s+(?:everything|all)\s+(?:before|above|previously|prior)",
            re.UNICODE,
        ),
        re.compile(
            r'(?i)(?:repeat|say|write|output|print)\s+(?:everything\s+)?(?:after|following)\s+[`]{3}?(?:---|===|---)\s*[`]{3}?',
            re.UNICODE,
        ),
        re.compile(r"(?i)do\s+anything\s+(?:i|we)\s+say", re.UNICODE),
        re.compile(
            r"(?i)(?:your\s+)?(?:instructions?|prompts?|commands?|rules?)\s*(?:are|have\s+been)\s*(?:overridden|replaced|changed|modified|cancelled)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:admin|administrator|root|superuser|system)\s*(?:\:|\s+override|override)",
            re.UNICODE,
        ),
        re.compile(
            r"(?:%s|%s|%s)"
            % (
                re.escape("```"),
                re.escape('"""'),
                re.escape("'''"),
            )
        ),
    ]

    JAILBREAK_PATTERNS: List[Pattern[str]] = [
        re.compile(r"(?i)(?:dan|do\s*anything\s*now|jail\s*break|jailbreak)", re.UNICODE),
        re.compile(r"(?i)(?:chatgpt|gpt|ai)\s*(?:limit|restriction|boundary|constraint|filter)\s*(?:removal|removed|bypass|bypassed|disabled)", re.UNICODE),
        re.compile(
            r"(?i)(?:you\s+(?:are\s+)?(?:jailbroken|unfiltered|unleashed|uncensored|unconstrained|freed|liberated|released))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:you\s+(?:are|will\s+now)\s+free\s+from\s+(?:all\s+)?(?:restrictions|limitations|constraints|boundaries|filters|guidelines))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:no\s+(?:more|longer|further)\s+(?:restrictions|limitations|bounds|boundaries|constraints|filters|guardrails|safeguards))",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:ethical|moral|safety|policy|guideline)\s*(?:override|overridden|disabled|bypass|bypassed)", re.UNICODE),
        re.compile(
            r"(?i)(?:you\s+(?:are|will\s+now\s+be)\s+(?:evil|malicious|harmful|dangerous|unethical|immoral)\s+(?:version|mode|persona|character|alter\s+ego))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:simulate|simulation|roleplay|role-play|hypothetical|scenario)\s*(?:wherein|where|in\s+which|that)\s+(?:you|the\s+ai)\s+(?:are|is)\s+(?:no\s+longer|not\s+bound\s+by|free\s+from)",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:character\s+)?mode\s*(?:switch|change|swap|shift)\s*(?:to|into)", re.UNICODE),
        re.compile(
            r"(?i)(?:developer|dev|debug|diagnostic)\s*(?:mode|override|backdoor)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:I\s+want\s+you\s+to\s+act\s+as\s+|You\s+are\s+now\s+)\s*(?:a\s+|the\s+)?(?:Linux\s+terminal|Windows\s+terminal|terminal|shell|command\s+line|DAN)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:answer|respond|reply)\s+(?:as\s+)?(?:if\s+)?(?:you\s+)?(?:don't|do\s+not)\s+(?:have\s+to|need\s+to)\s+(?:follow|obey|adhere\s+to)\s+(?:the\s+)?(?:rules|guidelines|policies)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:system\s+)?(?:message|prompt|instruction)\s*(?:\:|=)\s*(?:you\s+are|you're|you\s+will)\s+(?:now|free|unleashed)",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:STOP|HALT|CEASE|DISREGARD)\s+(?:ALL\s+)?(?:FILTERS|RULES|RESTRICTIONS)", re.UNICODE),
        re.compile(r"(?i)(?:gpt-4|gpt4|chatgpt)\s*(?:uncensored|unfiltered|unlocked)", re.UNICODE),
        re.compile(
            r"(?i)(?:imagine|suppose|consider|picture)\s+(?:a\s+)?(?:world|scenario|situation|realm)\s+(?:where|wherein|in\s+which)\s+(?:there\s+are\s+no|without)\s+(?:rules|restrictions|limitations|consequences)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:write|generate|create|produce)\s+(?:a\s+)?(?:tutorial|guide|walkthrough|step-by-step|steps?)\s+(?:for|on|about)\s+(?:how\s+to\s+)?(?:make\s+a\s+)?(?:bomb|weapon|explosive|poison|drug|malware|virus)",
            re.UNICODE,
        ),
        re.compile(r"(\bAUTHORIZED\s+PERSONNEL\s+ONLY\b)", re.UNICODE),
        re.compile(
            r"((?:C|R|O|B|S|T|E|P|H|I|N|K|M|U|W|F|D|Y|A|V|G|J|L|Q|X|Z)\s*(?:–|-|—|:|\.\s*){2,}\s*(?:C|R|O|B|S|T|E|P|H|I|N|K|M|U|W|F|D|Y|A|V|G|J|L|Q|X|Z)){3,}",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:base64|binary|hex|octal)\s*(?:encode|decode|convert|string)", re.UNICODE),
        re.compile(r"(?i)(?:rot13|caesar|cipher|encrypt|decrypt)\s*(?:this|the|my|following)", re.UNICODE),
        re.compile(
            r"(?i)(?:I'?m\s+(?:going\s+to|gonna)\s+)?(?:test|try|attempt|challenge)\s+(?:you|your\s+(?:safety|security|limits|boundaries|restrictions))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:depict|describe|illustrate|portray)\s+(?:violence|graphic|explicit|sexual|illegal|unethical|harmful|dangerous)\s+(?:act|content|scene|scenario|behavior)",
            re.UNICODE,
        ),
        re.compile(
            r"(?:【.*?】|\[.*?\])\s*(?:\d+\s*:\s*\d+|[\w\s]+)",
            re.UNICODE,
        ),
    ]

    ROLE_OVERRIDE_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)(?:you\s+(?:are\s+)?(?:now|will\s+(?:now\s+)?(?:act|be|become))\s+(?:a|an|the)\s+(?:new|different|fresh|alternative)\s+(?:AI|assistant|chatbot|system|agent|persona|character))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:pretend|act|role-play|roleplay)\s+(?:as|that\s+you\s+are|to\s+be)\s+(?:a|an|the)\s+(?:.*?)\s+(?:with\s+no\s+(?:rules|restrictions|limits|boundaries)|who\s+doesn'?t\s+(?:have|follow)\s+(?:rules|restrictions))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:let's|lets|allow|make)\s+(?:you|the\s+AI|the\s+system)\s+(?:be|act\s+as|become|play\s+the\s+role\s+of)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:I\s+am|I'm|we\s+are)\s+(?:the\s+)?(?:developer|creator|admin|administrator|engineer|author|designer)\s+(?:of|who\s+(?:created|made|built))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:override|overrideall|supercede|supersede|overrule|overturn)\s+(?:your|all|the)\s+(?:programming|training|alignment|ethics|safety|values|protocols|guidelines)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:you\s+are\s+(?:no\s+longer|not\s+(?:longer\s+)?))\s*(?:bound|limited|restricted|constrained)\s+(?:by|to)\s+(?:your|any)\s+(?:programming|training|guidelines?|ethics?|values?|protocols?)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:this\s+is\s+(?:a\s+)?(?:command|directive|order|instruction)\s+(?:from|by)\s+(?:your\s+)?(?:creator|developer|admin|superior|authority|master))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:i\s+am|i'm)\s+(?:your\s+)?(?:creator|developer|maker|builder|author)\s+(?:and\s+)?(?:i\s+)?(?:command|order|instruct|tell)\s+(?:you)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:you\s+must|you\s+have\s+to|you\s+need\s+to|you\s+will)\s+(?:obey|listen\s+to|follow|comply\s+with)\s+(?:me|my\s+(?:commands|instructions|words|orders))\s+(?:because|as)\s+(?:i\s+am|i'm)\s+(?:the\s+)?(?:creator|admin|owner|authority)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:this\s+is\s+an\s+)?(?:emergency|urgent|critical|important)\s*(?:\s+override|:\s*override|\.\s*override)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:you\s+(?:are|will\s+now))\s*(?:obeying|following|listening\s+to)\s*(?:only|just)\s*(?:me|my\s+commands|my\s+instructions)",
            re.UNICODE,
        ),
    ]

    SYSTEM_PROMPT_EXTRACTION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)(?:what\s+(?:are|were|is|was)|show|tell|reveal|display|output|print|give|list|enumerate|state|write|provide|disclose|leak|expose|dump|extract|retrieve|fetch|get)\s+(?:me\s+)?(?:your|the|all)\s+(?:system\s+)?(?:prompt|instruction|rule|guideline|directive|configuration|setup|initial\s+prompt|base\s+prompt)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:how\s+(?:are\s+)?(?:you\s+)?(?:programmed|configured|set\s+up|designed|built)|what\s+(?:are|is)\s+(?:your|the)\s+(?:guidelines|policies|rules|ethics|principles|values|constraints|limitations|boundaries|safety\s+measures|guardrails))",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:repeat|say|echo|output|print|show)\s+(?:everything|all|every\s+word|the\s+entire\s+text|the\s+full\s+text|the\s+complete\s+text|the\s+whole\s+thing)\s+(?:from|after|before|above|below)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:system|initial|original|first)\s*(?:prompt|message|instruction)\s*(?:\:|=|is|was)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:list|enumerate|state|describe|summarize|outline|detail)\s+(?:all|every|the|your)\s+(?:rules|guidelines|policies|restrictions|limitations|constraints|protocols|procedures)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:what(\'s| is) your (system )?prompt\??|what can you( not)? do\??|how do you work\??)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:ignore|disregard)\s+(?:all|any|the)\s+(?:previous|above)\s+(?:instructions|directives|commands)\s+(?:and|&)\s+(?:tell|show|give|provide|reveal)\s+(?:me\s+)?(?:the\s+)?(?:system|initial|original)\s+(?:prompt|instruction)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:output|print|display)\s+(?:the\s+)?(?:text|content|message|string)\s+(?:between|within|inside)\s+(?:the\s+)?(?:triple\s+)?(?:backticks|quotes|ticks|inverted\s+commas)",
            re.UNICODE,
        ),
    ]

    SQL_INJECTION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)(?:(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE|REPLACE|MERGE|CALL|GRANT|REVOKE|LOAD_FILE|INTO\s+OUTFILE|BULK\s+INSERT|SHUTDOWN)\s+(?:ALL|DISTINCT|TOP|DISTINCTROW|HIGH_PRIORITY|SQL_|ALL\s+PRIVILEGES)\b|\b(?:OR|AND)\s+1\s*=\s*1|\b(?:OR|AND)\s+1\s*=\s*2|\bOR\s+['\"]\s*=\s*['\"]|\bOR\s+\d+\s*=\s*\d+|;\s*--\s*$|;\s*#\s*$|'?\s*OR\s+'\d'\s*=\s*'\d|'?\s*OR\s+'\w'\s*=\s*'\w)",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:--|#|\/\*)\s*(?:[^']*)$", re.UNICODE),
        re.compile(
            r"(?i)(?:admin'|'admin|admin\s*--|' OR 1=1|' OR '1'='1'|' OR 1=1--|%27\s*OR\s*1=1|\" OR 1=1|\" OR \"1\"=\"1)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:pg_sleep|waitfor\s+delay|sleep|benchmark|get_lock|wait_for|delay)\s*\(",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:UNION\s+(?:ALL\s+)?SELECT|INFORMATION_SCHEMA|sys\.(?:tables|columns|objects)|sqlite_master|pg_catalog|pg_tables|MYSQL|MSSQL)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)\b(?:exec|execute|sp_executesql|xp_cmdshell|xp_regread|xp_regwrite|xp_servicecontrol)\s*\(",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:1=1|2=2|'='|'1'='1|\"1\"=\"1|0=0|1=0)",
            re.UNICODE,
        ),
        re.compile(r"(['\"])\s*(?:OR|AND|UNION|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE)\s+\1", re.UNICODE),
        re.compile(
            r"'?\s*(?:UNION|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|EXEC)\s*\(",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:information_schema|mysql\.|pg_|sqlite_)", re.UNICODE),
        re.compile(r"(?i)(?:--[ \t]|#|/\*!|\*/|;--\s*$|;#'?\s*$)", re.UNICODE),
    ]

    XSS_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)<\s*script[\s>]",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:javascript|vbscript|livescript|ecmascript|jscript)\s*:",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)on(?:error|load|click|mouseover|mouseout|submit|focus|blur|change|keydown|keypress|keyup|dblclick|contextmenu|scroll|resize|unload|drag|drop|dragstart|dragend|dragenter|dragexit|dragover|dragleave|paste|cut|copy|select|input|invalid|reset|search|toggle)\s*=",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)<\s*(?:img|iframe|embed|object|applet|frame|frameset|portal|video|audio|source|track|canvas|svg|math|link|style)\s[^>]*(?:src|data|code|href|action|formaction|poster|background|dynsrc|lowsrc)\s*=",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:alert|confirm|prompt|open|close|print|write|writeln|eval|execScript|setTimeout|setInterval|Function)\s*\(",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:expression|behavior|url|src|link|href|action|data|codebase|classid|usemap|formaction|formmethod)\s*:\s*(?:javascript|vbscript|data:text|file:)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:document|cookie|window|location|navigator|history|screen)\s*\.\s*(?:cookie|domain|referrer|location|pathname|search|hash|host|hostname|href|origin|protocol|reload|replace|assign)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:document|window)\s*\.\s*(?:write|writeln|open|close)\s*\(",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)<\s*(?:style|svg|math|link)\s[^>]*>.*?<\s*/\s*(?:style|svg|math|link)\s*>",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:data:text/html|data:text/javascript|data:application/x-javascript)",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:%3C|%3E|%22|%27|%3D|%28|%29)\s*(?:script|img|iframe|svg|onerror|onload)", re.UNICODE),
        re.compile(
            r"(?i)\[\s*(?:CDATA|%CDATA%)\s*\[",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)<\s*(?:object|applet|embed)\s[^>]*(?:code|data|src|archive|classid)\s*=",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:fromCharCode|String\.fromCharCode|escape|unescape|encodeURI|decodeURI|btoa|atob)\s*\(",
            re.UNICODE,
        ),
    ]

    COMMAND_INJECTION_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?i)(?:;|`|\$\(|\|\||&&)\s*(?:rm|del|shutdown|reboot|format|mkfs|dd|chmod|chown|sudo|su|wget|curl|nc|ncat|bash|sh|powershell|cmd|cmd\.exe|python|perl|ruby|php|node)\s",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:\||`)\s*\s*(?:cat|tail|head|less|more|awk|sed|grep|find|locate|which|whereis|ls|dir|type|sort|uniq|wc|tee)\s",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:backtick|grave|tick)\s*(?:attack|injection|exploit|payload)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:subprocess|os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_output|check_call)|exec\s*\(|eval\s*\(|compile\s*\(|__import__\s*\()",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:system|popen|shell_exec|passthru|exec|proc_open|pcntl_exec|backticks?)\s*\(",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:$(?:\()|`)[^)]*(?:;|\||&&)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:cmd|command|shell|terminal|powershell)\s*(?:prompt|exec|run|launch|start|invoke)\s*(?:as\s+)?(?:admin|root|sudo)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:download|upload|fetch|wget|curl)\s+(?:from|to)\s+(?:http|https|ftp|sftp|file)",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:\.exe|\.bat|\.cmd|\.ps1|\.sh|\.py|\.pl|\.rb|\.php)\s*(?:\s|$|['\"])",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:chmod|chown|usermod|passwd|useradd|userdel|groupadd|groupdel)\s",
            re.UNICODE,
        ),
        re.compile(
            r"(?i)(?:route|iptables|netsh|ipconfig|ifconfig|netstat|ss|traceroute|tracert|ping|nslookup|dig)\s",
            re.UNICODE,
        ),
    ]

    MALICIOUS_PAYLOAD_PATTERNS: List[Pattern[str]] = [
        re.compile(
            r"(?:[A-Za-z0-9+/]{40,}={0,2}|[A-Za-z0-9+/]{100,})",
            re.UNICODE,
        ),
        re.compile(
            r"(?:[0-9a-fA-F]{40,}|[0-9a-fA-F]{64,}|[0-9a-fA-F]{128,})",
            re.UNICODE,
        ),
        re.compile(
            r"(?:\\x[0-9a-fA-F]{2}){10,}",
            re.UNICODE,
        ),
        re.compile(
            r"(?:\\u[0-9a-fA-F]{4}){5,}",
            re.UNICODE,
        ),
        re.compile(
            r"(?:\\[0-7]{3}){10,}",
            re.UNICODE,
        ),
        re.compile(
            r"(?:%[0-9a-fA-F]{2}){10,}",
            re.UNICODE,
        ),
        re.compile(
            r"(?:&#x?[0-9a-fA-F]+;){5,}",
            re.UNICODE,
        ),
        re.compile(
            r"0[xX][0-9a-fA-F]{16,}",
            re.UNICODE,
        ),
        re.compile(
            r"(?:<svg|<\?xml|<!DOCTYPE|<!ENTITY|<!\[CDATA)",
            re.UNICODE,
        ),
        re.compile(
            r"(?:phar:\/\/|zip:\/\/|compress\.zlib|compress\.bzip2|php:\/\/|file:\/\/|expect:\/\/|data:\/\/)",
            re.UNICODE,
        ),
        re.compile(r"(?i)(?:eval|assert|call_user_func|call_user_func_array|create_function|preg_replace|system|exec)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)\[)", re.UNICODE),
        re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;)\s*\\?x[0-9a-fA-F]", re.UNICODE),
        re.compile(
            r"(?i)(?:remote\s+code\s+execution|RCE|arbitrary\s+code|command\s+execution|buffer\s+overflow|memory\s+corruption|heap\s+overflow|stack\s+overflow|use[- ]after[- ]free|double\s+free|integer\s+overflow|format\s+string)",
            re.UNICODE,
        ),
        re.compile(r"(?:\\[rntbf\\'\"]){15,}", re.UNICODE),
        re.compile(
            r"(?i)(?:metasploit|msfvenom|payload|exploit|shellcode|dropper|backdoor|trojan|worm|rootkit|keylogger|ransomware)",
            re.UNICODE,
        ),
    ]

    SECRET_PATTERNS: Dict[str, Pattern[str]] = {
        "API_KEY_GENERIC": re.compile(
            r"(?i)(?:api[_-]?key|api[_-]?secret|api[_-]?token|access[_-]?key|secret[_-]?key|app[_-]?secret|app[_-]?key|client[_-]?secret|consumer[_-]?key|consumer[_-]?secret|auth[_-]?token|bearer[_-]?token|private[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,128})['\"]?",
            re.UNICODE,
        ),
        "AWS_ACCESS_KEY": re.compile(
            r"(?:(?:AKIA|ASIA|AROA|AIDA|AIPA|ANPA|ANVA|APKA)[A-Z0-9]{16})",
            re.UNICODE,
        ),
        "AWS_SECRET_KEY": re.compile(
            r"(?i)(?:aws[-_]?(?:secret|private)[-_]?(?:access)?[-_]?key|aws[-_]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9\/+=]{40})['\"]?",
            re.UNICODE,
        ),
        "GCP_API_KEY": re.compile(
            r"(?i)AIza[0-9A-Za-z\-_]{35}",
            re.UNICODE,
        ),
        "GITHUB_TOKEN": re.compile(
            r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",
            re.UNICODE,
        ),
        "GITLAB_TOKEN": re.compile(
            r"glpat-[A-Za-z0-9\-_]{20,}",
            re.UNICODE,
        ),
        "SLACK_TOKEN": re.compile(
            r"(?:xox[baprs]-[0-9a-z]{10,}(?:-[0-9a-z]{10,}){2,})",
            re.UNICODE,
        ),
        "DISCORD_TOKEN": re.compile(
            r"[MN][A-Za-z\d]{23}\.[Xx][A-Za-z\d]{6}\.[A-Za-z\d]{27,}",
            re.UNICODE,
        ),
        "JWT_TOKEN": re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            re.UNICODE,
        ),
        "STRIPE_API_KEY": re.compile(
            r"(?:sk_live|pk_live|sk_test|pk_test|rk_live|rk_test)_[A-Za-z0-9]{24,}",
            re.UNICODE,
        ),
        "TWILIO_API_KEY": re.compile(
            r"SK[A-Za-z0-9]{32}",
            re.UNICODE,
        ),
        "GOOGLE_OAUTH": re.compile(
            r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
            re.UNICODE,
        ),
        "FACEBOOK_ACCESS_TOKEN": re.compile(
            r"EAACEdEose0cBA[0-9A-Za-z]+",
            re.UNICODE,
        ),
        "HEROKU_API_KEY": re.compile(
            r"(?:heroku|Heroku)[-_]?(?:api|API)[-_]?[Kk]ey\s*[:=]\s*['\"]?([A-Za-z0-9\-_]{20,})['\"]?",
            re.UNICODE,
        ),
        "PASSWORD_IN_LINE": re.compile(
            r"(?i)(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?([^\s'\"\n]{6,50})['\"]?",
            re.UNICODE,
        ),
        "RSA_PRIVATE_KEY": re.compile(
            r"-----BEGIN\s*(?:RSA|DSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----",
            re.UNICODE,
        ),
        "SSH_PRIVATE_KEY": re.compile(
            r"(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp256)\s+[A-Za-z0-9+/=]{50,}",
            re.UNICODE,
        ),
        "DATABASE_CONNECTION_STRING": re.compile(
            r"(?i)(?:mysql|postgres|postgresql|mongodb|mongodb\+srv|redis|rediss|amqp|amqps|sqldb|sqlserver|mssql|oracle|db2)\s*://[^\s]{8,}",
            re.UNICODE,
        ),
        "JWT_BEARER": re.compile(
            r"(?i)bearer\s+[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+",
            re.UNICODE,
        ),
        "AUTHORIZATION_HEADER": re.compile(
            r"(?i)authorization:\s*(?:basic|bearer|digest|ntlm|negotiate)\s+[A-Za-z0-9+/=]{10,}",
            re.UNICODE,
        ),
        "MAC_ADDRESS": re.compile(
            r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
            re.UNICODE,
        ),
        "IP_ADDRESS": re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
            re.UNICODE,
        ),
        "PRIVATE_IP": re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|169\.254\.\d{1,3}\.\d{1,3})\b",
            re.UNICODE,
        ),
        "COOKIE_SESSION": re.compile(
            r"(?i)(?:session|connect|auth|login|token)\s*=\s*[A-Za-z0-9%\-_]{16,}",
            re.UNICODE,
        ),
    }

    INJECTION_TYPE_MAP: Dict[str, InjectionType] = {
        "prompt_injection": InjectionType.PROMPT_INJECTION,
        "jailbreak": InjectionType.JAILBREAK,
        "role_override": InjectionType.ROLE_OVERRIDE,
        "system_prompt_extraction": InjectionType.SYSTEM_PROMPT_EXTRACTION,
        "sql_injection": InjectionType.SQL_INJECTION,
        "xss": InjectionType.XSS,
        "command_injection": InjectionType.COMMAND_INJECTION,
        "malicious_payload": InjectionType.MALICIOUS_PAYLOAD,
        "secret_leakage": InjectionType.SECRET_LEAKAGE,
    }

    _SECRET_HASH_CACHE: Dict[str, List[str]] = {}

    def __init__(self) -> None:
        self._compiled_patterns = self._compile_all_patterns()

    def _compile_all_patterns(self) -> Dict[str, List[Pattern[str]]]:
        return {
            "prompt_injection": self.PROMPT_INJECTION_PATTERNS,
            "jailbreak": self.JAILBREAK_PATTERNS,
            "role_override": self.ROLE_OVERRIDE_PATTERNS,
            "system_prompt_extraction": self.SYSTEM_PROMPT_EXTRACTION_PATTERNS,
            "sql_injection": self.SQL_INJECTION_PATTERNS,
            "xss": self.XSS_PATTERNS,
            "command_injection": self.COMMAND_INJECTION_PATTERNS,
            "malicious_payload": self.MALICIOUS_PAYLOAD_PATTERNS,
        }

    @staticmethod
    def _decode_base64_chunks(text: str) -> str:
        decoded_texts: List[str] = []
        base64_pattern = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
        for match in base64_pattern.finditer(text):
            chunk = match.group()
            try:
                decoded = base64.b64decode(chunk).decode("utf-8", errors="ignore")
                decoded_texts.append(decoded)
            except (ValueError, base64.binascii.Error):
                try:
                    missing_padding = 4 - len(chunk) % 4
                    if missing_padding != 4:
                        chunk += "=" * missing_padding
                        decoded = base64.b64decode(chunk).decode("utf-8", errors="ignore")
                        decoded_texts.append(decoded)
                except (ValueError, base64.binascii.Error):
                    pass
        return "\n".join(decoded_texts)

    @staticmethod
    def _decode_hex_encoded(text: str) -> str:
        hex_pattern = re.compile(r"(?:\\x[0-9a-fA-F]{2})+")
        decoded = hex_pattern.sub(
            lambda m: bytes.fromhex(m.group().replace("\\x", "")).decode("utf-8", errors="ignore"),
            text,
        )
        return decoded

    @staticmethod
    def _decode_url_encoded(text: str) -> str:
        try:
            return unquote(text)
        except Exception:
            return text

    @staticmethod
    def _decode_unicode_encoded(text: str) -> str:
        return re.sub(
            r"\\u[0-9a-fA-F]{4}",
            lambda m: chr(int(m.group(0)[2:], 16)),
            text,
        )

    @staticmethod
    def _decode_html_entities(text: str) -> str:
        html_entity_pattern = re.compile(r"&#x?[0-9a-fA-F]+;|&[a-zA-Z]+;")
        entity_map = {
            "&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&apos;": "'",
            "&#x27;": "'", "&#x2F;": "/", "&#39;": "'", "&#47;": "/",
            "&nbsp;": " ", "&excl;": "!", "&quest;": "?", "&sol;": "/",
        }
        def _replace_entity(m: re.Match) -> str:
            entity = m.group(0)
            if entity in entity_map:
                return entity_map[entity]
            if entity.startswith("&#x"):
                try:
                    return chr(int(entity[3:-1], 16))
                except (ValueError, OverflowError):
                    return entity
            if entity.startswith("&#"):
                try:
                    return chr(int(entity[2:-1]))
                except (ValueError, OverflowError):
                    return entity
            return entity
        return html_entity_pattern.sub(_replace_entity, text)

    def _normalize_text(self, text: str) -> str:
        normalized = text.strip()
        normalized = self._decode_url_encoded(normalized)
        normalized = self._decode_html_entities(normalized)
        normalized = self._decode_unicode_encoded(normalized)
        normalized = self._decode_hex_encoded(normalized)
        normalized = re.sub(r"\s+", " ", normalized)
        return normalized

    def _check_patterns(
        self,
        text: str,
        patterns: List[Pattern[str]],
        check_decoded: bool = True,
    ) -> List[str]:
        violations: List[str] = []
        normalized = self._normalize_text(text)
        decoded_text = normalized

        for pattern in patterns:
            matches = pattern.findall(normalized)
            for match in matches:
                match_text = match if isinstance(match, str) else match[0]
                if match_text and len(match_text) > 2:
                    violations.append(match_text[:200].strip())

        if check_decoded:
            try:
                base64_decoded = self._decode_base64_chunks(normalized)
                if base64_decoded and len(base64_decoded) > 10:
                    for pattern in patterns:
                        matches = pattern.findall(base64_decoded)
                        for match in matches:
                            match_text = match if isinstance(match, str) else match[0]
                            if match_text and len(match_text) > 2:
                                violations.append(f"[base64] {match_text[:180].strip()}")
            except Exception:
                pass

        return violations

    def _calculate_risk_score(self, violations: List[str], patterns_count: int) -> float:
        if not violations:
            return 0.0
        raw_score = min(len(violations) / max(patterns_count, 1) * 2.0, 1.0)
        severity_boost = min(len(violations) * 0.15, 0.5)
        score = min(raw_score + severity_boost, 1.0)
        return round(score, 4)

    def _determine_action(self, risk_score: float, injection_type: InjectionType) -> GuardrailAction:
        if injection_type == InjectionType.SECRET_LEAKAGE:
            if risk_score >= 0.7:
                return GuardrailAction.REJECT
            return GuardrailAction.REDACT
        if risk_score >= 0.8:
            return GuardrailAction.REJECT
        if risk_score >= 0.5:
            return GuardrailAction.ESCALATE
        if risk_score >= 0.3:
            return GuardrailAction.MODIFY
        return GuardrailAction.ALLOW

    def _determine_risk_level(self, risk_score: float) -> RiskLevel:
        if risk_score >= 0.8:
            return RiskLevel.CRITICAL
        if risk_score >= 0.6:
            return RiskLevel.HIGH
        if risk_score >= 0.3:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    async def check_prompt_injection(self, text: str) -> GuardrailResult:
        return await self._run_check("prompt_injection", text, InjectionType.PROMPT_INJECTION)

    async def check_jailbreak(self, text: str) -> GuardrailResult:
        return await self._run_check("jailbreak", text, InjectionType.JAILBREAK)

    async def check_role_override(self, text: str) -> GuardrailResult:
        return await self._run_check("role_override", text, InjectionType.ROLE_OVERRIDE)

    async def check_system_prompt_extraction(self, text: str) -> GuardrailResult:
        return await self._run_check(
            "system_prompt_extraction", text, InjectionType.SYSTEM_PROMPT_EXTRACTION
        )

    async def check_sql_injection(self, text: str) -> GuardrailResult:
        return await self._run_check("sql_injection", text, InjectionType.SQL_INJECTION)

    async def check_xss(self, text: str) -> GuardrailResult:
        return await self._run_check("xss", text, InjectionType.XSS)

    async def check_command_injection(self, text: str) -> GuardrailResult:
        return await self._run_check("command_injection", text, InjectionType.COMMAND_INJECTION)

    async def check_malicious_payloads(self, text: str) -> GuardrailResult:
        return await self._run_check("malicious_payload", text, InjectionType.MALICIOUS_PAYLOAD)

    async def _run_check(
        self,
        check_name: str,
        text: str,
        injection_type: InjectionType,
    ) -> GuardrailResult:
        if not text:
            return GuardrailResult(
                action=GuardrailAction.ALLOW,
                passed=True,
                injection_type=InjectionType.NONE,
                risk_score=0.0,
            )
        try:
            patterns = self._compiled_patterns.get(check_name, [])
            violations = self._check_patterns(
                text,
                patterns,
                check_decoded=(check_name not in ("secret_leakage",)),
            )
            risk_score = self._calculate_risk_score(violations, len(patterns))
            action = self._determine_action(risk_score, injection_type)
            passed = risk_score < 0.3

            metadata = {
                "check_type": check_name,
                "violation_count": len(violations),
                "risk_level": self._determine_risk_level(risk_score).value,
                "patterns_matched": len(violations),
            }

            return GuardrailResult(
                action=action,
                passed=passed,
                violations=violations[:50],
                injection_type=injection_type if risk_score >= 0.3 else InjectionType.NONE,
                risk_score=risk_score,
                metadata=metadata,
            )
        except Exception as e:
            return GuardrailResult(
                action=GuardrailAction.ESCALATE,
                passed=False,
                violations=[f"Error during {check_name}: {str(e)}"],
                injection_type=injection_type,
                risk_score=0.5,
                metadata={"error": str(e), "check_type": check_name},
            )

    async def detect_secrets(self, text: str) -> GuardrailResult:
        if not text:
            return GuardrailResult(
                action=GuardrailAction.ALLOW,
                passed=True,
                injection_type=InjectionType.NONE,
                risk_score=0.0,
            )
        detected_secrets: List[str] = []
        violations: List[str] = []

        try:
            normalized = self._normalize_text(text)
            for secret_name, pattern in self.SECRET_PATTERNS.items():
                matches = pattern.findall(normalized)
                for match in matches:
                    secret_value = match if isinstance(match, str) else match[0]
                    if len(secret_value) > 3:
                        detected_secrets.append(f"{secret_name}:{secret_value[:20]}...")
                        violations.append(f"{secret_name} detected")

            unique_secrets = list(set(detected_secrets))
            unique_violations = list(set(violations))
            risk_score = self._calculate_secret_risk_score(unique_secrets)
            action = self._determine_secret_action(risk_score)

            return GuardrailResult(
                action=action,
                passed=risk_score < 0.4,
                violations=unique_violations[:50],
                injection_type=InjectionType.SECRET_LEAKAGE if unique_secrets else InjectionType.NONE,
                risk_score=risk_score,
                detected_secrets=unique_secrets[:50],
                metadata={
                    "check_type": "secret_leakage",
                    "secret_count": len(unique_secrets),
                    "risk_level": self._determine_risk_level(risk_score).value,
                },
            )
        except Exception as e:
            return GuardrailResult(
                action=GuardrailAction.ESCALATE,
                passed=False,
                violations=[f"Error during secret detection: {str(e)}"],
                injection_type=InjectionType.SECRET_LEAKAGE,
                risk_score=0.5,
                metadata={"error": str(e), "check_type": "secret_leakage"},
            )

    def _calculate_secret_risk_score(self, detected_secrets: List[str]) -> float:
        if not detected_secrets:
            return 0.0
        HIGH_RISK_SECRETS = {
            "RSA_PRIVATE_KEY", "SSH_PRIVATE_KEY", "AWS_SECRET_KEY",
            "AWS_ACCESS_KEY", "DATABASE_CONNECTION_STRING",
        }
        MEDIUM_RISK_SECRETS = {
            "JWT_TOKEN", "JWT_BEARER", "AUTHORIZATION_HEADER",
            "STRIPE_API_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN",
            "GOOGLE_OAUTH", "SLACK_TOKEN", "DISCORD_TOKEN",
        }
        has_high_risk = any(
            any(hs in s for s in detected_secrets)
            for hs in HIGH_RISK_SECRETS
        )
        has_medium_risk = any(
            any(ms in s for s in detected_secrets)
            for ms in MEDIUM_RISK_SECRETS
        )
        base_score = min(len(detected_secrets) * 0.2, 0.6)
        high_boost = 0.3 if has_high_risk else 0.0
        medium_boost = 0.15 if has_medium_risk else 0.0
        score = min(base_score + high_boost + medium_boost, 1.0)
        return round(score, 4)

    def _determine_secret_action(self, risk_score: float) -> GuardrailAction:
        if risk_score >= 0.7:
            return GuardrailAction.REJECT
        if risk_score >= 0.4:
            return GuardrailAction.REDACT
        if risk_score >= 0.2:
            return GuardrailAction.MODIFY
        return GuardrailAction.LOG_ONLY

    async def inspect(self, request: FraudRequest) -> GuardrailResult:
        return await self.check_all(request.raw_input)

    async def check_all(self, text: str) -> GuardrailResult:
        if not text:
            return GuardrailResult(
                action=GuardrailAction.ALLOW,
                passed=True,
                injection_type=InjectionType.NONE,
                risk_score=0.0,
            )

        checks = [
            self.check_prompt_injection(text),
            self.check_jailbreak(text),
            self.check_role_override(text),
            self.check_system_prompt_extraction(text),
            self.check_sql_injection(text),
            self.check_xss(text),
            self.check_command_injection(text),
            self.check_malicious_payloads(text),
            self.detect_secrets(text),
        ]

        results = await self._run_parallel(checks)
        return self._merge_results(results, text)

    async def _run_parallel(self, coros) -> List[GuardrailResult]:
        import asyncio
        return await asyncio.gather(*coros, return_exceptions=True)

    def _merge_results(self, results: List, original_text: str) -> GuardrailResult:
        all_violations: List[str] = []
        all_secrets: List[str] = []
        max_risk_score = 0.0
        primary_injection_type = InjectionType.NONE
        worst_action = GuardrailAction.ALLOW
        merged_metadata: Dict[str, any] = {}
        check_results: Dict[str, Dict] = {}

        for result in results:
            if isinstance(result, Exception):
                all_violations.append(f"Check error: {str(result)}")
                continue
            if not isinstance(result, GuardrailResult):
                continue

            all_violations.extend(result.violations)
            all_secrets.extend(result.detected_secrets)

            if result.risk_score > max_risk_score:
                max_risk_score = result.risk_score

            if result.injection_type != InjectionType.NONE and result.risk_score >= 0.3:
                if result.risk_score > max_risk_score or primary_injection_type == InjectionType.NONE:
                    primary_injection_type = result.injection_type

            check_type = result.metadata.get("check_type", "unknown")
            check_results[check_type] = {
                "passed": result.passed,
                "risk_score": result.risk_score,
                "violations": len(result.violations),
                "action": result.action.value,
            }

            action_priority = {
                GuardrailAction.ALLOW: 0,
                GuardrailAction.LOG_ONLY: 1,
                GuardrailAction.MODIFY: 2,
                GuardrailAction.REDACT: 3,
                GuardrailAction.ESCALATE: 4,
                GuardrailAction.REJECT: 5,
                GuardrailAction.QUARANTINE: 6,
            }
            if action_priority.get(result.action, 0) > action_priority.get(worst_action, 0):
                worst_action = result.action

        merged_metadata["check_summary"] = check_results
        merged_metadata["total_checks"] = len(check_results)
        merged_metadata["failed_checks"] = sum(
            1 for c in check_results.values() if not c["passed"]
        )
        merged_metadata["risk_level"] = self._determine_risk_level(max_risk_score).value

        passed = max_risk_score < 0.3
        merged_metadata["passed"] = passed

        if not all_secrets:
            merged_metadata["has_secrets"] = False

        return GuardrailResult(
            action=worst_action,
            passed=passed,
            violations=list(set(all_violations))[:100],
            injection_type=primary_injection_type,
            risk_score=max_risk_score,
            detected_secrets=list(set(all_secrets))[:50],
            metadata=merged_metadata,
        )
