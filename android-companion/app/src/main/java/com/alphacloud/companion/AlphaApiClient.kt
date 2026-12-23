package com.alphacloud.companion

import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Minimal zero-dependency Alpha Cloud Turbo v2 Upload API client.
 * Supports Bearer token auth and parallel/resumable chunked uploads over LAN or Tailscale.
 */
class AlphaApiClient(
    private val baseUrl: String,
    private val bearerToken: String,
) {
    private val root = baseUrl.trimEnd('/')

    private fun open(method: String, path: String): HttpURLConnection {
        val conn = URL("$root$path").openConnection() as HttpURLConnection
        conn.instanceFollowRedirects = false
        conn.requestMethod = method
        conn.connectTimeout = 10_000
        conn.readTimeout = 120_000
        conn.setRequestProperty("Authorization", "Bearer $bearerToken")
        return conn
    }

    fun uploadStreamResumable(
        dirPath: String,
        filename: String,
        totalSize: Long,
        fingerprint: String,
        visibility: String = "shared",
        streamProvider: () -> InputStream,
        chunkSize: Int = 8 * 1024 * 1024,
    ): Boolean {
        // 1. Init or resume upload session
        val initConn = open("POST", "/api/v2/uploads/init")
        initConn.doOutput = true
        initConn.setRequestProperty("Content-Type", "application/json")
        val payload = JSONObject()
            .put("dir_path", dirPath)
            .put("filename", filename)
            .put("total_size", totalSize)
            .put("chunk_size", chunkSize)
            .put("volume_id", "auto")
            .put("visibility", visibility)
            .put("fingerprint", fingerprint)
            .put("target_kind", "drive")
        initConn.outputStream.use { it.write(payload.toString().toByteArray()) }
        if (initConn.responseCode !in 200..299) {
            initConn.disconnect()
            return false
        }
        val initJson = JSONObject(initConn.inputStream.bufferedReader().readText())
        initConn.disconnect()

        val uploadId = initJson.getString("upload_id")
        val srvChunk = initJson.getInt("chunk_size")
        val received = mutableSetOf<Int>()
        val rxArr: JSONArray? = initJson.optJSONArray("received_chunks")
        if (rxArr != null) {
            for (i in 0 until rxArr.length()) received.add(rxArr.getInt(i))
        }

        // 2. Stream missing chunks sequentially (low RAM: single reusable buffer)
        val buf = ByteArray(srvChunk)
        streamProvider().use { input ->
            var idx = 0
            while (true) {
                var filled = 0
                while (filled < srvChunk) {
                    val n = input.read(buf, filled, srvChunk - filled)
                    if (n <= 0) break
                    filled += n
                }
                if (filled == 0 && idx > 0) break
                if (!received.contains(idx)) {
                    val cConn = open("PUT", "/api/v2/uploads/$uploadId/chunks/$idx")
                    cConn.doOutput = true
                    cConn.setFixedLengthStreamingMode(filled)
                    cConn.setRequestProperty("Content-Type", "application/octet-stream")
                    cConn.outputStream.use { it.write(buf, 0, filled) }
                    val ok = cConn.responseCode in 200..299
                    cConn.disconnect()
                    if (!ok) return false
                }
                idx++
                if (filled < srvChunk) break
            }
        }

        // 3. Complete upload (O(1) server-side atomic rename)
        val compConn = open("POST", "/api/v2/uploads/$uploadId/complete")
        compConn.doOutput = true
        compConn.setRequestProperty("Content-Type", "application/json")
        compConn.outputStream.use { it.write("{}".toByteArray()) }
        val ok = compConn.responseCode in 200..299
        compConn.disconnect()
        return ok
    }
}
