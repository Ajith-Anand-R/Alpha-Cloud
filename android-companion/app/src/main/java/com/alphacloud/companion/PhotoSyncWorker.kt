package com.alphacloud.companion

import android.content.ContentUris
import android.content.Context
import android.provider.MediaStore
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Periodic Wi-Fi-only background photo/video backup worker using Alpha Cloud Turbo v2 resumable API.
 * Survives app swipe-away, OS force-stop recovery, and device reboots via WorkManager.
 */
class PhotoSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val prefs = applicationContext.getSharedPreferences("alpha_companion", Context.MODE_PRIVATE)
        val serverUrl = prefs.getString("server_url", null)?.trim().orEmpty()
        val token = prefs.getString("bearer_token", null)?.trim().orEmpty()
        if (serverUrl.isEmpty() || token.isEmpty()) return Result.success()

        val lastTs = prefs.getLong("last_media_ts", 0L)
        val client = AlphaApiClient(serverUrl, token)
        val resolver = applicationContext.contentResolver
        val monthFmt = SimpleDateFormat("yyyy/MM", Locale.US)

        val projection = arrayOf(
            MediaStore.Images.Media._ID,
            MediaStore.Images.Media.DISPLAY_NAME,
            MediaStore.Images.Media.SIZE,
            MediaStore.Images.Media.DATE_MODIFIED,
        )
        val selection = "${MediaStore.Images.Media.DATE_MODIFIED} > ?"
        val sort = "${MediaStore.Images.Media.DATE_MODIFIED} ASC"

        var newestTs = lastTs
        val cursor = resolver.query(
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            projection,
            selection,
            arrayOf(lastTs.toString()),
            sort,
        ) ?: return Result.success()

        cursor.use { c ->
            val idCol = c.getColumnIndexOrThrow(MediaStore.Images.Media._ID)
            val nameCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DISPLAY_NAME)
            val sizeCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.SIZE)
            val modCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DATE_MODIFIED)

            while (c.moveToNext()) {
                if (isStopped) break
                val id = c.getLong(idCol)
                val name = c.getString(nameCol) ?: "photo_$id.jpg"
                val size = c.getLong(sizeCol)
                val modSec = c.getLong(modCol)
                if (size <= 0) continue

                val uri = ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
                val dir = "/Photos/${monthFmt.format(Date(modSec * 1000))}"
                val fp = "$size:$modSec:$id"
                val ok = runCatching {
                    client.uploadStreamResumable(
                        dirPath = dir,
                        filename = name,
                        totalSize = size,
                        fingerprint = fp,
                        visibility = "private",
                        streamProvider = { resolver.openInputStream(uri) ?: error("Cannot open URI") },
                    )
                }.getOrDefault(false)
                if (ok && modSec > newestTs) {
                    newestTs = modSec
                    prefs.edit().putLong("last_media_ts", newestTs).apply()
                }
            }
        }
        return Result.success()
    }
}
