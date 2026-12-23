package com.alphacloud.companion

import android.content.ContentUris
import android.content.Context
import android.provider.MediaStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Periodic photo backup worker using the Alpha Cloud resumable upload API.
 */
class PhotoSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val prefs = applicationContext.getSharedPreferences("alpha_companion", Context.MODE_PRIVATE)
        val serverUrl = prefs.getString("server_url", null)?.trim().orEmpty()
        val token = prefs.getString("bearer_token", null)?.trim().orEmpty()
        if (serverUrl.isEmpty() || token.isEmpty()) return@withContext Result.failure()

        val lastTs = prefs.getLong("last_media_ts", 0L)
        val lastId = prefs.getLong("last_media_id", 0L)
        val client = AlphaApiClient(serverUrl, token)
        val resolver = applicationContext.contentResolver
        val monthFmt = SimpleDateFormat("yyyy/MM", Locale.US)

        val projection = arrayOf(
            MediaStore.Images.Media._ID,
            MediaStore.Images.Media.DISPLAY_NAME,
            MediaStore.Images.Media.SIZE,
            MediaStore.Images.Media.DATE_MODIFIED,
        )
        val modified = MediaStore.Images.Media.DATE_MODIFIED
        val mediaId = MediaStore.Images.Media._ID
        val selection = "$modified > ? OR ($modified = ? AND $mediaId > ?)"
        val sort = "$modified ASC, $mediaId ASC"

        val cursor = try {
            resolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                selection,
                arrayOf(lastTs.toString(), lastTs.toString(), lastId.toString()),
                sort,
            )
        } catch (_: SecurityException) {
            return@withContext Result.failure()
        } ?: return@withContext Result.retry()

        cursor.use { c ->
            val idCol = c.getColumnIndexOrThrow(MediaStore.Images.Media._ID)
            val nameCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DISPLAY_NAME)
            val sizeCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.SIZE)
            val modCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DATE_MODIFIED)

            while (c.moveToNext()) {
                if (isStopped) return@withContext Result.retry()
                val id = c.getLong(idCol)
                val name = c.getString(nameCol) ?: "photo_$id.jpg"
                val size = c.getLong(sizeCol)
                val modSec = c.getLong(modCol)
                if (size <= 0) continue

                val uri = ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
                val dir = "/Photos/${monthFmt.format(Date(modSec * 1000))}"
                val fp = "$size:$modSec:$id"
                val ok = try {
                    client.uploadStreamResumable(
                        dirPath = dir,
                        filename = name,
                        totalSize = size,
                        fingerprint = fp,
                        visibility = "private",
                        streamProvider = { resolver.openInputStream(uri) ?: error("Cannot open URI") },
                    )
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    false
                }
                if (!ok) return@withContext Result.retry()
                if (!prefs.edit().putLong("last_media_ts", modSec).putLong("last_media_id", id).commit()) {
                    return@withContext Result.retry()
                }
            }
        }
        Result.success()
    }
}
