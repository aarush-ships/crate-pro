package com.aarush.cratepro

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.abs

data class MobileFileItem(
    val uri: Uri,
    val name: String,
    val ext: String,
    val sizeBytes: Long,
    val lastModified: Long,
    val dateIso: String,
    val kind: String,
    val sha256: String,
    val badge: String,
    val localSummary: String,
    val dhash: Long? = null,
    val sharpness: Double = 0.0,
    val thumbnail: Bitmap? = null,
    val isSensitive: Boolean = false,
    val unusedScore: Int = 0,
    val unusedReasons: List<String> = emptyList()
)

data class MobileCompareGroup(
    val id: String,
    val reason: String,
    val recommendedKeepUri: Uri,
    val files: List<MobileFileItem>
)

object VisualXray {
    private val imageExts = setOf(".jpg", ".jpeg", ".png", ".webp", ".bmp", ".heic")
    private val tempExts = setOf(".tmp", ".temp", ".bak", ".part", ".crdownload")
    private val installerExts = setOf(".apk", ".apks", ".xapk", ".exe", ".msi")
    private val dateFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)

    fun scanFolder(resolver: ContentResolver, tree: DocumentFile, maxFiles: Int = 250): List<MobileFileItem> {
        val out = mutableListOf<MobileFileItem>()
        val nowMs = System.currentTimeMillis()

        for (doc in tree.listFiles().sortedBy { it.name?.lowercase() ?: "" }) {
            if (out.size >= maxFiles) break
            if (!doc.isFile) continue
            val name = doc.name ?: continue
            val ext = if (name.contains('.')) "." + name.substringAfterLast('.').lowercase() else ""
            val size = doc.length()
            val mtime = doc.lastModified()
            val ageDays = maxOf(0L, (nowMs - mtime) / 86_400_000L).toInt()
            val dateIso = dateFmt.format(Date(if (mtime > 0) mtime else nowMs))

            val kind = when {
                ext in imageExts -> "image"
                ext == ".pdf" -> "pdf"
                ext in installerExts -> "installer"
                ext in tempExts -> "temp"
                else -> "document"
            }

            val sha = if (size in 1L..50_000_000L) computeSha256(resolver, doc.uri) else ""
            var badge = kind.uppercase(Locale.US)
            var summary = "${formatBytes(size)} · Modified $dateIso"
            var dhash: Long? = null
            var sharpness = 0.0
            var thumb: Bitmap? = null

            if (kind == "image") {
                val bmp = decodeScaledBitmap(resolver, doc.uri, 384)
                if (bmp != null) {
                    thumb = bmp
                    dhash = computeDhash(bmp)
                    sharpness = computeLaplacianSharpness(bmp)
                    val sharpTag = if (sharpness >= 120) "Sharp" else if (sharpness >= 35) "Moderate" else "Blurry"
                    badge = "Image (${bmp.width}x${bmp.height})"
                    summary = "$sharpTag image (sharpness ${sharpness.toInt()}) · ${formatBytes(size)}"
                }
            } else if (kind == "pdf") {
                val pdfInfo = renderPdfPageOne(resolver, doc.uri)
                if (pdfInfo != null) {
                    thumb = pdfInfo.first
                    badge = "PDF (${pdfInfo.second}p)"
                    summary = "${pdfInfo.second}-page PDF · ${formatBytes(size)}"
                }
            }

            val reasons = mutableListOf<String>()
            var score = 0
            if (size == 0L) { score += 45; reasons.add("Empty 0-byte file") }
            if (ext in tempExts) { score += 55; reasons.add("Temporary file") }
            if (ext in installerExts && ageDays >= 14) { score += 40; reasons.add("Old APK/installer (${ageDays}d)") }
            if (ageDays >= 60) { score += 30; reasons.add("Untouched for ${ageDays}d") }

            out.add(
                MobileFileItem(
                    uri = doc.uri,
                    name = name,
                    ext = ext,
                    sizeBytes = size,
                    lastModified = mtime,
                    dateIso = dateIso,
                    kind = kind,
                    sha256 = sha,
                    badge = badge,
                    localSummary = summary,
                    dhash = dhash,
                    sharpness = sharpness,
                    thumbnail = thumb,
                    isSensitive = Sanitizer.isSensitiveName(name),
                    unusedScore = minOf(score, 100),
                    unusedReasons = reasons
                )
            )
        }
        return out
    }

    fun groupComparisons(files: List<MobileFileItem>, hammingThreshold: Int = 8): List<MobileCompareGroup> {
        val groups = mutableListOf<MobileCompareGroup>()
        val exactUris = mutableSetOf<Uri>()

        // 1. Exact SHA-256 duplicates
        files.filter { it.sha256.isNotEmpty() && it.sizeBytes > 0 }
            .groupBy { it.sha256 }
            .forEach { (sha, list) ->
                if (list.size >= 2) {
                    val ordered = list.sortedWith(compareBy<MobileFileItem> { it.name.length }.thenByDescending { it.lastModified })
                    ordered.drop(1).forEach { exactUris.add(it.uri) }
                    groups.add(
                        MobileCompareGroup(
                            id = "exact-${sha.take(8)}",
                            reason = "${ordered.size} identical copies (SHA-256 match)",
                            recommendedKeepUri = ordered.first().uri,
                            files = ordered
                        )
                    )
                }
            }

        // 2. Near-duplicate images via 64-bit dHash + Laplacian sharpness winner
        val images = files.filter { it.kind == "image" && it.dhash != null && it.uri !in exactUris }
        val visited = mutableSetOf<Uri>()
        for (i in images.indices) {
            val base = images[i]
            if (base.uri in visited) continue
            val cluster = mutableListOf(base)
            for (j in i + 1 until images.size) {
                val other = images[j]
                if (other.uri in visited) continue
                val dist = java.lang.Long.bitCount(base.dhash!! xor other.dhash!!)
                if (dist <= hammingThreshold) cluster.add(other)
            }
            if (cluster.size >= 2) {
                cluster.forEach { visited.add(it.uri) }
                val ordered = cluster.sortedByDescending { it.sharpness }
                groups.add(
                    MobileCompareGroup(
                        id = "visual-${i}",
                        reason = "Visually similar images — ${ordered.first().name} is sharpest",
                        recommendedKeepUri = ordered.first().uri,
                        files = ordered
                    )
                )
            }
        }
        return groups
    }

    fun computeDhash(bmp: Bitmap): Long {
        val scaled = Bitmap.createScaledBitmap(bmp, 9, 8, true)
        var bits = 0L
        for (y in 0 until 8) {
            for (x in 0 until 8) {
                val l1 = luma(scaled.getPixel(x, y))
                val l2 = luma(scaled.getPixel(x + 1, y))
                bits = (bits shl 1) or (if (l2 > l1) 1L else 0L)
            }
        }
        return bits
    }

    fun computeLaplacianSharpness(bmp: Bitmap): Double {
        val w = minOf(bmp.width, 256)
        val h = minOf(bmp.height, 256)
        val scaled = Bitmap.createScaledBitmap(bmp, maxOf(w, 4), maxOf(h, 4), true)
        val sw = scaled.width
        val sh = scaled.height
        val gray = DoubleArray(sw * sh)
        for (y in 0 until sh) {
            for (x in 0 until sw) {
                gray[y * sw + x] = luma(scaled.getPixel(x, y)).toDouble()
            }
        }
        var sum = 0.0
        var sumSq = 0.0
        var count = 0
        for (y in 1 until sh - 1) {
            for (x in 1 until sw - 1) {
                val v = gray[(y - 1) * sw + x] + gray[(y + 1) * sw + x] +
                    gray[y * sw + (x - 1)] + gray[y * sw + (x + 1)] - 4.0 * gray[y * sw + x]
                sum += v
                sumSq += v * v
                count++
            }
        }
        if (count == 0) return 0.0
        val mean = sum / count
        return abs((sumSq / count) - (mean * mean))
    }

    fun bitmapToJpegBytes(bmp: Bitmap, quality: Int = 80): ByteArray {
        val bos = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.JPEG, quality, bos)
        return bos.toByteArray()
    }

    private fun luma(pixel: Int): Int {
        val r = (pixel shr 16) and 0xFF
        val g = (pixel shr 8) and 0xFF
        val b = pixel and 0xFF
        return (r * 299 + g * 587 + b * 114) / 1000
    }

    private fun decodeScaledBitmap(resolver: ContentResolver, uri: Uri, maxDim: Int): Bitmap? {
        return try {
            val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
            val maxSide = maxOf(opts.outWidth, opts.outHeight)
            var sample = 1
            while (maxSide / sample > maxDim * 2) sample *= 2
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            resolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, decodeOpts) }
        } catch (_: Exception) {
            null
        }
    }

    private fun renderPdfPageOne(resolver: ContentResolver, uri: Uri): Pair<Bitmap, Int>? {
        return try {
            resolver.openFileDescriptor(uri, "r")?.use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    val count = renderer.pageCount
                    if (count <= 0) return null
                    renderer.openPage(0).use { page ->
                        val bmp = Bitmap.createBitmap(320, 420, Bitmap.Config.ARGB_8888)
                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        Pair(bmp, count)
                    }
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun computeSha256(resolver: ContentResolver, uri: Uri): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            resolver.openInputStream(uri)?.use { stream ->
                val buf = ByteArray(16384)
                while (true) {
                    val read = stream.read(buf)
                    if (read <= 0) break
                    md.update(buf, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.1f MB", mb)
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }
}
