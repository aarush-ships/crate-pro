package com.aarush.cratepro

import org.json.JSONObject
import java.text.Normalizer

data class AiProposal(
    val suggestedStem: String,
    val category: String,
    val plainSummary: String,
    val keyFacts: List<String>,
    val proposedFilename: String,
    val source: String,
    val shieldBlocked: Boolean = false
)

object Sanitizer {
    private val reservedStems = setOf(
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"
    )

    private val blockedExtensions = setOf(
        ".exe", ".apk", ".bat", ".cmd", ".ps1", ".sh", ".vbs", ".msi", ".lnk", ".scr"
    )

    private val sensitiveKeywords = listOf(
        "aadhaar", "aadhar", "pancard", "pan_card", "passport", "voter",
        "driving_license", "tax", "itr", "bank", "statement", "salary",
        "payslip", "medical", "prescription", "insurance", "password", "secret"
    )

    private val illegalChars = Regex("[<>:\"/\\\\|?*\\x00-\\x1f]")
    private val multiSep = Regex("[\\s_-]{2,}")
    private val safeCat = Regex("[^A-Za-z0-9_-]+")

    fun isSensitiveName(filename: String): Boolean {
        val lower = filename.lowercase()
        return sensitiveKeywords.any { lower.contains(it) }
    }

    fun sanitizeStem(raw: String, maxLen: Int = 72): String {
        if (raw.isBlank()) return "Untitled-File"
        var cleaned = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC)
        cleaned = cleaned.replace("..", "-")
        cleaned = illegalChars.replace(cleaned, "-")
        cleaned = cleaned.replace(" ", "-")
        cleaned = multiSep.replace(cleaned, "-")
        cleaned = cleaned.trim(' ', '.', '-', '_')
        if (cleaned.isEmpty()) return "Untitled-File"

        val firstSeg = cleaned.substringBefore('.').lowercase()
        if (firstSeg in reservedStems) {
            cleaned = "_$cleaned"
        }
        if (cleaned.length > maxLen) {
            cleaned = cleaned.take(maxLen).trimEnd(' ', '.', '-', '_')
        }
        return cleaned.ifEmpty { "Untitled-File" }
    }

    fun buildSafeFilename(
        originalExt: String,
        suggestedStem: String,
        datePrefix: String,
        category: String
    ): String {
        val cleanExt = originalExt.lowercase().let {
            if (it.isNotEmpty() && !it.startsWith(".")) ".$it" else it
        }.let { illegalChars.replace(it, "").trimEnd(' ', '.') }

        val cleanCat = safeCat.replace(category.trim(), "-").trim('-', '_').take(24)
        val stem = sanitizeStem(suggestedStem, 64)
        val parts = listOf(datePrefix, cleanCat, stem).filter { it.isNotBlank() }
        return parts.joinToString("_") + cleanExt
    }

    /**
     * Strict OWASP LLM01:2026 validation: strips unexpected fields and blocks extension spoofing.
     */
    fun validateAiJson(
        json: JSONObject,
        originalExt: String,
        datePrefix: String,
        source: String
    ): AiProposal {
        var rawStem = json.optString("suggested_stem", "").trim()
        if (rawStem.contains('.')) {
            val maybeExt = "." + rawStem.substringAfterLast('.').lowercase()
            if (maybeExt in blockedExtensions || maybeExt == originalExt.lowercase()) {
                rawStem = rawStem.substringBeforeLast('.')
            }
        }
        val cleanStem = sanitizeStem(rawStem, 64)
        val rawCat = json.optString("category", "General").trim()
        val cleanCat = safeCat.replace(rawCat, "-").trim('-', '_').take(24).ifEmpty { "General" }
        val summary = json.optString("plain_summary", "Plain-English summary ready.")
            .replace(Regex("[\\x00-\\x1f]+"), " ")
            .trim()
            .take(260)

        val facts = mutableListOf<String>()
        val arr = json.optJSONArray("key_facts")
        if (arr != null) {
            for (i in 0 until minOf(arr.length(), 4)) {
                val item = arr.optString(i, "").trim().take(48)
                if (item.isNotEmpty()) facts.add(item)
            }
        }

        val proposed = buildSafeFilename(originalExt, cleanStem, datePrefix, cleanCat)
        return AiProposal(
            suggestedStem = cleanStem,
            category = cleanCat,
            plainSummary = summary,
            keyFacts = facts,
            proposedFilename = proposed,
            source = source
        )
    }
}
