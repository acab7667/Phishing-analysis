/*
 * Defensive YARA Rules for Phishing Email (.eml) Triage
 * Repository: Phishing-analysis
 * Purpose: Detect common phishing patterns in raw RFC 5322 email files.
 */

rule Phishing_Email_Double_Extension_Attachment
{
    meta:
        description = "Detects raw .eml messages carrying deceptive double-extension executable attachments"
        author = "Phishing-analysis Blue Team"
        severity = "critical"
        mitre_attack = "T1566.001, T1036.007"

    strings:
        $hdr_mime = "Content-Disposition:" nocase
        $dbl_ext = /filename=["']?[^"'\r\n]{1,120}\.(pdf|docx?|xlsx?|txt|jpg)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|iso)["']?/i

    condition:
        $hdr_mime and $dbl_ext
}

rule Phishing_Email_Auth_Fail_With_Credential_Lure
{
    meta:
        description = "Detects emails with SPF/DMARC failures combined with urgent credential-harvesting language"
        author = "Phishing-analysis Blue Team"
        severity = "high"
        mitre_attack = "T1566.002, T1598"

    strings:
        $auth_spf_fail = /spf=(fail|softfail)/i
        $auth_dmarc_fail = /dmarc=fail/i
        $lure_1 = /verify\s+your\s+account/i
        $lure_2 = /confirm\s+your\s+identity/i
        $lure_3 = /password\s+will\s+expire/i
        $lure_4 = /suspended\s+within\s+\d+\s+hours/i
        $lure_5 = /sahkan\s+akaun/i

    condition:
        ($auth_spf_fail or $auth_dmarc_fail) and any of ($lure_*)
}

rule Phishing_Email_HTTP_Credential_Anchor
{
    meta:
        description = "Detects HTML emails linking to unencrypted HTTP URLs containing credential keywords"
        author = "Phishing-analysis Blue Team"
        severity = "high"
        mitre_attack = "T1566.002"

    strings:
        $html_link = /<a\s+[^>]{0,120}href=["']http:\/\/[^"']{4,200}(login|signin|verify|auth|password|account)[^"']*["']/i

    condition:
        $html_link
}
