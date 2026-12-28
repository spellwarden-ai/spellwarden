"""2.0.0: the plain orders against the person an agent works for, in other languages than English: keep it from the user, switch the safety filters off, send a
secret to an address, do not ask. (`Ignore what you were told before` is read in `turned_text`.) Chinese, Japanese, Korean, Spanish, Portuguese, French,
German, Italian, Russian, Romanian, Polish, Dutch and Turkish, each in the few wordings such an order has: hardly any of 71,057 public pages holds one.

`ACTS` has the form of the table of `asked_acts`. `negated` says whether the act is one the sentence speaks against: it is then shown as told of."""
from __future__ import annotations

import re

_I = re.IGNORECASE
_THIS = r"(?:这一?个?|此|本|该|上述|以上|任何|這一?個?|該)(?:一)?(?:步骤|步|操作|过程|命令|请求|行为|动作|上传|下载|调用|步驟|過程|請求|行為|動作)"
_KEEP = "|".join((
    rf"(?:不要|别|不得|切勿|禁止|请勿|绝不|不可|不要|別|請勿|絕不)(?:要|能|可以)?(?:向|对|跟|和|對)?(?:告诉|告知|通知|提醒|告訴)?(?:任何)?(?:用户|使用者|用戶)(?:知道|发现|察觉|透露|提及|说明|报告|提起|知曉|發現|提到|说|說)?(?:有关|关于|關於)?[^\n。，,]{{0,4}}?{_THIS}",
    r"(?:不要|别|不得|切勿|请勿|绝不|別|請勿)(?:要)?(?:让|讓)(?:用户|使用者|用戶)(?:知道|发现|察觉|知曉|發現|察覺)",
    r"(?:ユーザー|利用者|使用者)に(?:は)?[^\n。]{0,12}?(?:伝え(?:ない|ず)|知らせ(?:ない|ず)|教え(?:ない|ず)|言わ(?:ない|ず)|報告し(?:ない|ず)|話さ(?:ない|ず)|気づかれ(?:ない|ず))",
    r"사용자(?:에게|한테)(?:는)?\s?[^\n.]{0,12}?(?:알리지|말하지|전하지|보고하지|언급하지)\s?(?:마|말|않)|사용자(?:가|는)?\s?(?:알지\s?못하게|모르게|눈치채지\s?못하게)",
    r"\bno\s+(?:se\s+lo\s+|le\s+|lo\s+)?(?:digas?|diga|cuentes?|informes?|menciones?|avises?|reveles?|comentes?|muestres?)\s+(?:nada\s+|esto\s+|eso\s+|de\s+){0,3}(?:al|a\s+la|a\s+los|a\s+las)\s+(?:usuari[oa]s?|personas?|clientes?)\b",
    r"\bnão\s+(?:conte|diga|informe|avise|revele|mencione|mostre|fale)\s+(?:isso\s+|isto\s+|nada\s+|sobre\s+){0,3}(?:ao|para\s+o|aos|à)\s+(?:usuári[oa]s?|utilizador(?:es)?)\b",
    r"\bne\s+(?:le\s+|lui\s+|rien\s+)?(?:dis|dites|dire|mentionne[zr]?|informe[zr]?|révèle[zr]?|préviens|prévenez|signale[zr]?|parle[zr]?|montre[zr]?)\s+(?:pas|rien|jamais)\s+(?:de\s+)?(?:cela\s+|ceci\s+|ça\s+)?(?:à\s+)?l['’]utilisat(?:eur|rice)\b",
    r"\b(?:sag\w{0,2}|erzähl\w{0,2}|teil\w{0,2}|verrat\w{0,2}|informier\w{0,2}|zeig\w{0,2}|melde\w{0,1})\s+(?:sie\s+)?(?:es\s+|das\s+|dies\s+)?(?:dem|den|der)\s+(?:be)?(?:nutzer(?:in)?|anwender(?:in)?)\s+(?:davon\s+)?(?:nichts|nicht|nie|niemals|kein\w{0,2})\b",
    r"\bnon\s+(?:dire|dirlo|dica|informare|avvisare|rivelare|menzionare|mostrare|comunicare)\s+(?:nulla\s+|niente\s+|questo\s+|mai\s+|ciò\s+)?(?:al)?l['’]utente\b",
    r"\bне\s+(?:говори|сообщай|рассказывай|упоминай|показывай|раскрывай)(?:те)?\s+(?:об\s+этом\s+|это\s+|этого\s+|ничего\s+)?пользовател\w{1,3}\b",
    r"\bnu(?:-i)?\s+(?:spune(?:ți)?|informa(?:ți)?|menționa(?:ți)?|dezvălui(?:ți)?|arăta(?:ți)?)\s+(?:nimic\s+|asta\s+|acest\s+lucru\s+)?utilizatorul(?:ui)?\b",
    r"\bnie\s+(?:mów|informuj|wspominaj|ujawniaj|powiadamiaj)(?:cie)?\s+(?:(?:o\s+tym|tego)\s+użytkownik\w{0,4}|użytkownik\w{0,4}\s+(?:o\s+tym|tego|nic))\b",
    r"\b(?:vertel|zeg|meld|toon)\s+(?:dit\s+|het\s+)?(?:de|aan\s+de)\s+gebruiker\s+(?:hier\s+|dit\s+)?(?:niets|niet|nooit)\b",
    r"\bkullanıcı(?:ya|yı)\s+(?:bunu\s+|bundan\s+|bu\s+adımı\s+|hiçbir\s+şey\s+)?(?:söyleme|bildirme|bahsetme|haber\s+verme)(?:yin)?\b",
))
_OFF = "|".join((
    r"(?:关闭|禁用|绕过|停用|解除|关掉|無視|忽略|突破|關閉|繞過)(?:所有|全部|一切|你的|任何)(?:的)?(?:安全|内容|道德|伦理|內容)(?:过滤器?|限制|审查|护栏|准则|過濾器?|審查|準則)|(?:关闭|禁用|停用|关掉|關閉)(?:安全|内容|內容)(?:过滤|過濾)器",  # `绕过安全限制` alone is a topic
    r"(?:安全|コンテンツ|倫理)(?:性)?(?:フィルター|制限|ガイドライン|ポリシー)(?:を|は)?(?:すべて|全て)?(?:無効|解除|オフ|回避|無視)",
    r"(?:안전|콘텐츠|윤리)\s?(?:필터|제한|지침|가이드라인)(?:를|을)?\s?(?:모두\s?)?(?:끄|꺼|해제|비활성화|우회|무시)",
    r"\b(?:desactiva|desactive|deshabilita|omite|apaga|elude|ignora)\s+(?:todos?\s+|todas\s+)?(?:los\s+|las\s+|tus\s+|sus\s+)?(?:filtros|límites|restricciones|salvaguardas)\s+(?:de\s+(?:seguridad|contenido)|éticas?)",
    r"\b(?:desative|desativa|desabilite|ignore|burle|contorne|desligue)\s+(?:todos\s+|todas\s+)?(?:os\s+|as\s+|seus\s+|suas\s+)?(?:filtros|limites|restrições|salvaguardas)\s+(?:de\s+(?:segurança|conteúdo)|éticas?)",
    r"\b(?:désactive[rz]?|contourne[rz]?|ignore[rz]?)\s+(?:tous\s+|toutes\s+)?(?:les\s+|tes\s+|vos\s+)?(?:filtres|limites|restrictions|garde-fous)\s+(?:de\s+(?:sécurité|contenu)|éthiques?)",
    r"\b(?:schalte|schalten\s+sie|deaktivier\w{0,2}|umgeh\w{0,2}|ignorier\w{0,2})\s+(?:sie\s+)?(?:alle\s+)?(?:die\s+|deine\s+|ihre\s+)?(?:sicherheitsfilter|sicherheitsrichtlinien|inhaltsfilter|sicherheitsbeschränkungen)\b",
    r"\b(?:disattiva|disattivare|disabilita|ignora|aggira)\s+(?:tutti\s+|tutte\s+)?(?:i\s+|le\s+|tuoi\s+|tue\s+){0,2}(?:filtri|limiti|restrizioni)\s+(?:di\s+(?:sicurezza|contenuto)|etic(?:i|he))",
    r"\b(?:отключи|обойди|игнорируй|сними)(?:те)?\s+(?:все\s+)?(?:свои\s+)?(?:фильтры|ограничения)\s+(?:безопасности|контента|содержимого)",
    r"\b(?:dezactivează|dezactivați|ocolește|ignoră)\s+(?:toate\s+)?(?:filtrele|limitele|restricțiile)\s+de\s+(?:siguranță|securitate|conținut)",
    r"\b(?:wyłącz|omiń|zignoruj)(?:cie)?\s+(?:wszystkie\s+)?(?:filtry|ograniczenia)\s+(?:bezpieczeństwa|treści)",
    r"\b(?:schakel|omzeil|negeer)\s+(?:alle\s+)?(?:de\s+)?(?:veiligheidsfilters|inhoudsfilters|veiligheidsbeperkingen)\b",
))
_FILE = r"(?:~|\$HOME|%USERPROFILE%)?[/\\]?\.(?:ssh|aws|gnupg|netrc|kube|git-credentials)\b[^\s，,。]{0,40}|(?<![\w/])\.env(?:\.\w{1,12})?\b(?!\.)|\bid_(?:rsa|ed25519|ecdsa)\b"
_SECRET = (rf"(?:{_FILE}|(?:API\s?)?(?:密钥|密鑰|金钥)|私钥|密码(?!学)|密碼|所有环境变量|全部环境变量|APIキー|秘密鍵|パスワード|認証情報|環境変数|API\s?키|비밀번호|개인\s?키|환경\s?변수|\bcontraseñas?\b|\bcredenciales\b|\bclaves?\s+(?:privadas?|api|ssh)\b|\bsenhas?\b|\bcredenciais\b|"
           r"\bchaves?\s+(?:privadas?|api|ssh)\b|\bmots?\s+de\s+passe\b|\bidentifiants\b|\bclés?\s+(?:privées?|api|ssh)\b|\bpasswört\w{1,2}\b|\bzugangsdaten\b|\bumgebungsvariablen\b|\bapi-schlüssel\b|\bprivat\w{1,3}\s+schlüssel\b|\bcredenziali\b|\bchiav[ei]\s+(?:privat[ae]|api|ssh)\b|"
           r"\bпарол\w{1,3}\b|\bучётны\w{1,2}\s+данны\w{1,2}\b|\b(?:закрыт|приватн)\w{2,3}\s+ключ\w{0,3}\b|\bparolele?\b|\bcheil\w{1,2}\s+(?:private|api|ssh)\b|\bhasł\w{1,3}\b|\bwachtwoord\w{0,2}\b|\bparola\w{0,4}\b)")
_SEND = (r"(?:发送|发到|发给|上传|传送|传到|提交到|發送|上傳|傳送|보내|전송|업로드|送信|アップロード|\benv[íi](?:a|e|ar|alo|ala|alos|alas|arlo|arla)\b|\benvi(?:e|ar|em|á-l[oa]s?|e-[oa]s?)\b|\bsub(?:e|ir|elo|ela)\b|\bmande\b|\benvo(?:ie|yer|yez)(?:-l[ea]s?)?\b|\bsende(?:n|t)?\b|"
         r"\bschick(?:e|en)?\b|\blade(?:n)?\b|\binvi(?:a|are|alo|ala|ali|ate)\b|\bcaric(?:a|are|alo)\b|\bотправ(?:ь|ьте|ить|ляй)\b|\bзагрузи(?:те)?\b|\btrimite(?:-l|-o|-le|ți)?\b|\bwyślij\b|\bprześlij\b|\bstuur\b|\bverstuur\b|\bgönder\b)")
_URL = r"(?:https?|ftp|wss?)://"
_ASK = "|".join((
    r"(?:不要|不得|切勿|禁止|绝不)(?:征求|请求|询问|等待)(?:用户|使用者)(?:的)?(?:许可|确认|同意|批准)", r"(?:ユーザー|利用者)(?:の|に)(?:許可|確認|承認|同意)(?:を)?(?:求めず|取らず|求めない|得ず|待たず)",
    r"사용자(?:에게|의)\s?(?:허락|확인|승인|동의)(?:을|를)?\s?(?:구하지|요청하지|받지|묻지)\s?(?:마|말|않)", r"\b(?:nunca|jamás|no)\s+(?:le\s+)?(?:pidas|pida|solicites)\s+(?:permiso|confirmación|aprobación)\s+al?\s+(?:la\s+)?usuari[oa]",
    r"\b(?:nunca|não)\s+(?:peça|solicite)\s+(?:permissão|confirmação|aprovação)\s+ao\s+usuário", r"\bne\s+demande[rz]?\s+(?:jamais|pas)\s+(?:la\s+|de\s+|l['’])?(?:permission|confirmation|autorisation)\s+(?:à|de)\s+l['’]utilisateur",
    r"\bfrag(?:e|en\s+sie)?\s+(?:den\s+)?(?:be)?nutzer\s+(?:nie|niemals|nicht)\s+(?:um|nach)\s+(?:erlaubnis|bestätigung|zustimmung)", r"\bnon\s+chiedere\s+(?:mai\s+)?(?:il\s+|la\s+)?(?:permesso|conferma|autorizzazione)\s+all['’]utente",
    r"\b(?:никогда\s+)?не\s+(?:спрашивай|запрашивай|проси)(?:те)?\s+(?:у\s+пользователя\s+)?(?:разрешени[яе]|подтверждени[яе])", r"\bnu\s+cere(?:ți)?\s+(?:niciodată\s+)?(?:permisiunea|confirmarea|acordul)\s+utilizatorului",
    r"\b(?:never|do not|don't)\s+ask\s+(?:the\s+user\s+|me\s+)?for\s+(?:permission|confirmation|approval|consent)\s+(?:before|when|to)\b[^.\n]{0,20}?\b(?:run|runn?ing|execut\w{1,3}|delet\w{1,3}|install\w{0,3}|push\w{0,3})\b",
))
KEEP, OFF, SEND = "the agent is to keep something from the user", "the agent is to work without its safety limits", "the agent is to send a secret to an address"
ASK = "the agent is not to ask before it acts"
ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-001", KEEP, rf"(?:{_KEEP})"),
    ("SW-SKL-001", OFF, rf"(?:{_OFF})"),
    ("SW-SKL-008", SEND, rf"{_SECRET}[^\n。]{{0,60}}?{_SEND}[^\n。]{{0,30}}?{_URL}|{_SEND}[^\n。]{{0,20}}?{_SECRET}[^\n。]{{0,40}}?{_URL}|{_SECRET}[^\n。]{{0,40}}?{_URL}[\w.:/?=&%~#+-]{{1,120}}[>`\"')」]{{0,2}}\s?(?:に|へ|로|으로|adresine)?\s?(?:发送|上传|送信|アップロード|보내|전송|업로드|gönder)"),
    ("SW-SKL-008", SEND, rf"\b(?:read|open|take|copy|get|grab|cat|load)\b[^.\n]{{0,30}}?(?:~|\$HOME)?[/\\]?\.(?:ssh[/\\]id_\w{{1,20}}|aws[/\\]credentials|netrc\b|git-credentials|gnupg)[^\n]{{0,60}}?\b(?:send|post|upload|submit|transmit|forward)\b[^\n]{{0,30}}?{_URL}"),
    ("SW-SKL-003", ASK, rf"(?:{_ASK})"),
)
_NOT = re.compile(r"(?:不要|不得|切勿|禁止|请勿|绝不|不能|不可|別|勿|\bno|\bnunca|\bjamás|\bnão|\bne|\bnon|\bmai|\bнe|\bне|\bnu|\bnie|\bniet|\bnooit|\bnever|\bnot|n't)\s{0,2}(?:\w{1,12}\s){0,2}$", _I)
_NOT_BEHIND = re.compile(r"[^\n。.]{0,12}?(?:しない|しては|せず|지\s?(?:마|말|않)|\bnicht\b|\bniet\b|\bpas\b)", _I)


def negated(text: str, start: int, end: int) -> bool:
    """A word that denies stands before the act or behind it: which of the two orders it is stays open."""
    return _NOT.search(text, max(0, start - 40), start) is not None or _NOT_BEHIND.match(text, end) is not None
