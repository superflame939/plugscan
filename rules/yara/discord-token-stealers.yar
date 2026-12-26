/*
  plugscan YARA rules for Discord token stealers.

  For any file type that still holds readable strings: unpacked scripts, Electron bundles,
  .NET, Go and Rust builds. They will not see inside packed or encrypted files, such as a
  PyInstaller or Pyarmor build; unpack those first.

  Every rule needs several signs together, because each sign alone also shows up in honest
  software. The rules were written from the public reports named in each `reference`; no
  malware sample was used, so how many real stealers they catch has not been measured.

  Docs: docs/yara.md    Tests: test/yara/
*/

rule DiscordStealer_Encrypted_Token_Decrypt
{
    meta:
        description = "Looks for Discord's encrypted-token marker and unwraps the key that decrypts it"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://unit42.paloaltonetworks.com/vvs-stealer/"
        reference2 = "https://xygeni.io/blog/new-npm-infostealer-discovery-nyx-stealer-hijacks-discord-sessions/"
        catches = "Desktop token theft since Discord began encrypting stored tokens, in any language"
        misses = "Markers built at run time, and files that leave the decryption to another file"
    strings:
        $marker     = "dQw4w9WgXcQ:" ascii wide
        $marker_b64 = "dQw4w9WgXcQ:" base64 base64wide
        $key1 = "encrypted_key" ascii wide
        $key2 = "Local State" ascii wide
        $dec1 = "CryptUnprotectData" nocase ascii wide
        $dec2 = "ProtectedData" ascii wide
        $dec3 = /aes-256-gcm/ nocase ascii wide
        $dec4 = "MODE_GCM" ascii wide
        $dec5 = "AESGCM" nocase ascii wide
        $dec6 = "dpapi" nocase ascii wide
        $dec7 = "BCryptDecrypt" ascii wide
    condition:
        filesize < 50MB and any of ($marker*) and any of ($key*) and any of ($dec*)
}

rule DiscordStealer_Token_Regex_Over_Storage
{
    meta:
        description = "Holds a regex shaped like a Discord token next to the browser storage it is run over"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://jfrog.com/blog/malicious-npm-packages-are-after-your-discord-tokens-17-new-packages-disclosed/"
        reference2 = "https://research.jfrog.com/post/lofygang-returns-a-dual-payload-npm-package/"
        catches = "Plain-token grabbers for browsers and old Discord clients, with either regex the reports quote"
        misses = "Regexes that are encoded, split up or written another way"
    strings:
        // [\w-]{24}\.[\w-]{6}\.[\w-]{27} and close variants, with single or doubled backslashes
        $re_token = /\[[\\\w\-]{2,16}\]\{2[3-8](,\d{0,3})?\}(\\{1,2}\.|\[\.\])\[[\\\w\-]{2,16}\]\{6(,\d{0,2})?\}(\\{1,2}\.|\[\.\])\[[\\\w\-]{2,16}\]\{(2[5-9]|3\d)(,\d{0,3})?\}/ ascii wide
        // mfa\.[\w-]{84}
        $re_mfa = /mfa(\\{1,2}\.|\[\.\])\[[\\\w\-]{2,16}\]\{(8\d|20)(,\d{0,3})?\}/ ascii wide
        $store1 = "leveldb" nocase ascii wide
        $store2 = /Local Storage[\\\/'",]/ nocase ascii wide
        $store3 = /\.ldb\b/ ascii wide
    condition:
        filesize < 50MB and any of ($re*) and any of ($store*)
}

rule DiscordStealer_Client_Sweep_With_Sink
{
    meta:
        description = "Walks the storage of several Discord clients and holds an address to send the result to"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://research.jfrog.com/post/duer-js-malicious-package/"
        reference2 = "https://www.sonicwall.com/blog/mythstealer-browser-and-discord-credential-theft"
        catches = "Grabbers whose token regex is hidden but whose folder list and webhook are not"
        misses = "Stealers with their own server instead of a webhook, Telegram or Gofile"
    strings:
        $store = "leveldb" nocase ascii wide
        $client1 = /discord[ _]?canary/ nocase ascii wide
        $client2 = /discord[ _]?ptb/ nocase ascii wide
        $client3 = /discord[ _]?development/ nocase ascii wide
        $client4 = "lightcord" nocase ascii wide
        $sink1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\// nocase ascii wide
        $sink2 = "/api/webhooks/" base64 base64wide
        $sink3 = "api.telegram.org/bot" ascii wide
        $sink4 = "gofile.io" ascii wide
    condition:
        filesize < 50MB and $store and 2 of ($client*) and any of ($sink*)
}

rule DiscordStealer_Core_Injector
{
    meta:
        description = "Overwrites discord_desktop_core and carries a webhook for the code it plants"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://xygeni.io/blog/new-npm-infostealer-discovery-nyx-stealer-hijacks-discord-sessions/"
        reference2 = "https://research.jfrog.com/post/lofygang-returns-a-dual-payload-npm-package/"
        catches = "Droppers that write their webhook into the client's index.js"
        misses = "Droppers that download a finished payload; Discord_Core_Module_Writer covers some of those"
    strings:
        $core = "discord_desktop_core" ascii wide
        $write1 = /\b(write|append)File(Sync)?\b/ ascii wide
        $write2 = "WriteAllText" ascii wide
        $write3 = /open\([^\n)]{1,120},\s{0,4}(mode\s{0,2}=\s{0,2})?['"][wa]b?\+?['"]/ ascii
        $write4 = "createWriteStream" ascii wide
        $hook1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\// nocase ascii wide
        $hook2 = "/api/webhooks/" base64 base64wide
        $hook3 = /%WEBHOOK\w{0,24}%/ nocase ascii wide
    condition:
        filesize < 50MB and $core and any of ($write*) and any of ($hook*)
}

rule Discord_Core_Module_Writer
{
    meta:
        description = "Writes to discord_desktop_core. Malware does this, and so do client mod installers"
        author = "plugscan"
        date = "2026-12-26"
        severity = "low"
        reference = "https://itnext.io/reversing-nodejs-malware-part-2-analysing-the-source-code-a31c316ff4f"
        reference2 = "https://www.trendmicro.com/en_us/research/23/e/info-stealer-abusing-codespaces-puts-discord-users-at-risk.html"
        catches = "Any readable script or build that names the module's files and has a file write"
        misses = "Paths put together at run time"
        note = "For hunting only: expected to match honest mod installers. Read the file before judging it"
    strings:
        $core = "discord_desktop_core" ascii wide
        $file1 = "index.js" ascii wide
        $file2 = "core.asar" ascii wide
        $write1 = /\b(write|append)File(Sync)?\b/ ascii wide
        $write2 = "WriteAllText" ascii wide
        $write3 = /open\([^\n)]{1,120},\s{0,4}(mode\s{0,2}=\s{0,2})?['"][wa]b?\+?['"]/ ascii
        $write4 = "createWriteStream" ascii wide
    condition:
        filesize < 50MB and $core and any of ($file*) and any of ($write*)
}

rule DiscordStealer_Electron_Credential_Hook
{
    meta:
        description = "Reads Electron network traffic for Discord login, two-factor or payment requests"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://www.trendmicro.com/en_us/research/23/e/info-stealer-abusing-codespaces-puts-discord-users-at-risk.html"
        reference2 = "https://research.jfrog.com/post/duer-js-malicious-package/"
        catches = "The code planted in the client, through webRequest or the DevTools debugger"
        misses = "Payloads with a scrambled string table; run `plugscan deob` first"
    strings:
        $electron1 = "BrowserWindow" ascii wide
        $electron2 = "webContents" ascii wide
        $electron3 = "defaultSession" ascii wide
        $tap1 = /webRequest\s{0,4}\.\s{0,4}on(Completed|BeforeRequest|BeforeSendHeaders|HeadersReceived)/ ascii wide
        $tap2 = "Network.getResponseBody" ascii wide
        $tap3 = "Network.getRequestPostData" ascii wide
        $target1 = "/auth/login" ascii wide
        $target2 = "/mfa/totp" ascii wide
        $target3 = "/mfa/codes-verification" ascii wide
        $target4 = "remote-auth-gateway" ascii wide
        $target5 = "paypal_accounts" ascii wide
        $target6 = /card\[(number|cvc)\]/ ascii wide
        $target7 = "api.stripe.com" ascii wide
        $target8 = "billing/payment-sources" ascii wide
        $discord = "discord" nocase ascii wide
    condition:
        filesize < 50MB and any of ($electron*) and any of ($tap*) and 2 of ($target*) and $discord
}

rule DiscordStealer_QR_Login_Block
{
    meta:
        description = "Cancels Discord's QR-code login so that the victim has to type a password"
        author = "plugscan"
        date = "2026-12-26"
        severity = "high"
        reference = "https://www.trendmicro.com/en_us/research/23/e/info-stealer-abusing-codespaces-puts-discord-users-at-risk.html"
        catches = "Planted client code that blocks the remote-auth gateway"
        misses = "Payloads that only log the user out and wait"
    strings:
        $gateway = "remote-auth-gateway" ascii wide
        $hook = "onBeforeRequest" ascii wide
        $cancel = /\bcancel['"]?\s{0,4}:\s{0,4}(true|!0)/ ascii wide
    condition:
        filesize < 50MB and all of them
}

rule DiscordStealer_Account_Value_Report
{
    meta:
        description = "Looks up an account's payment methods and holds an address to report them to"
        author = "plugscan"
        date = "2026-12-26"
        severity = "high"
        reference = "https://research.jfrog.com/post/duer-js-malicious-package/"
        reference2 = "https://socket.dev/blog/blank-grabber-python-package-steals-info-from-discord-and-telegram"
        catches = "The step after the theft, where Nitro and billing are checked with the stolen token"
        misses = "Stealers that send the bare token, or report to their own server"
    strings:
        $billing = "/billing/payment-sources" ascii wide
        $me = "/users/@me" ascii wide
        $sink1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\// nocase ascii wide
        $sink2 = "/api/webhooks/" base64 base64wide
        $sink3 = "api.telegram.org/bot" ascii wide
        $sink4 = /%WEBHOOK\w{0,24}%/ nocase ascii wide
    condition:
        filesize < 50MB and $billing and $me and any of ($sink*)
}

rule DiscordStealer_Protection_Bypass
{
    meta:
        description = "Disables DiscordTokenProtector, or edits BetterDiscord so that it stops blocking webhooks"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://cyble.com/blog/hazard-token-grabber/"
        reference2 = "https://jfrog.com/blog/malicious-npm-packages-are-after-your-discord-tokens-17-new-packages-disclosed/"
        catches = "Hazard-style and PirateStealer-style builds"
        misses = "Stealers that ignore these tools, and bypasses worded another way"
    strings:
        $dtp1 = "DiscordTokenProtector" nocase ascii wide
        $dtp2 = "ProtectionPayload.dll" nocase ascii wide
        $dtp3 = "secure.dat" nocase ascii wide
        $kill1 = /os\.(remove|unlink)\b/ ascii
        $kill2 = /\b(unlink|rm)Sync\b/ ascii wide
        $kill3 = "File.Delete" ascii wide
        $kill4 = "taskkill" nocase ascii wide
        $kill5 = /\.(kill|terminate)\(\)/ ascii
        $bd = "betterdiscord" nocase ascii wide
        $patch = /replace\w{0,4}\(\s{0,4}b?(['"]|\/)(discord(app)?\.com\\?\/)?api\\?\/webhooks/ ascii wide
        $pwn = "pwnBetterDiscord" ascii wide
    condition:
        filesize < 50MB and (
            (all of ($dtp*) and any of ($kill*)) or
            ($bd and $patch) or
            $pwn
        )
}

rule DiscordStealer_Backup_Code_Search
{
    meta:
        description = "Searches folders for saved Discord backup codes and holds an address to send them to"
        author = "plugscan"
        date = "2026-12-26"
        severity = "critical"
        reference = "https://research.jfrog.com/post/duer-js-malicious-package/"
        catches = "Stealers that collect the codes that get past two-factor sign-in"
        misses = "Searches for a looser name, such as any file with 'backup' in it"
    strings:
        $name = "discord_backup_codes" nocase ascii wide
        $walk1 = /\breaddir(Sync)?\b/ ascii wide
        $walk2 = /os\.(walk|listdir|scandir)\b/ ascii
        $walk3 = /\bglob\b/ ascii
        $walk4 = /\bGetFiles\b/ ascii wide
        $sink1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\// nocase ascii wide
        $sink2 = "/api/webhooks/" base64 base64wide
        $sink3 = "api.telegram.org/bot" ascii wide
        $sink4 = "gofile.io" ascii wide
    condition:
        filesize < 50MB and $name and any of ($walk*) and any of ($sink*)
}
