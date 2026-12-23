package com.alphacloud.companion

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.documentfile.provider.DocumentFile
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

/**
 * Ultra-light setup activity for Alpha Cloud Companion:
 * - Saves server URL & auth token
 * - Schedules Wi-Fi-only periodic PhotoSyncWorker
 * - Provides consented SAF folder picker for WhatsApp local backups (honors Scoped Storage)
 */
class MainActivity : Activity() {
    companion object {
        private const val REQ_SAF_WHATSAPP = 4001
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("alpha_companion", Context.MODE_PRIVATE)
        val pad = (16 * resources.displayMetrics.density).toInt()
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad * 2, pad, pad)
        }

        val title = TextView(this).apply {
            text = "Alpha Cloud Companion"
            textSize = 22f
        }
        val bat = DeviceTelemetry.readBattery(this)
        val info = TextView(this).apply {
            text = "Battery: ${bat.opt("percentage")}% · ${bat.opt("temperature_c")}°C"
            setPadding(0, 8, 0, 24)
        }
        val urlIn = EditText(this).apply {
            hint = "Server URL (e.g. http://100.81.7.38:8090)"
            setText(prefs.getString("server_url", "http://100.81.7.38:8090"))
        }
        val tokIn = EditText(this).apply {
            hint = "Bearer session token"
            setText(prefs.getString("bearer_token", ""))
        }
        val saveBtn = Button(this).apply {
            text = "Save & Enable Wi-Fi Auto-Backup"
            setOnClickListener {
                prefs.edit()
                    .putString("server_url", urlIn.text.toString().trim())
                    .putString("bearer_token", tokIn.text.toString().trim())
                    .apply()
                schedulePhotoSync()
                Toast.makeText(this@MainActivity, "Wi-Fi photo sync scheduled (hourly)", Toast.LENGTH_SHORT).show()
            }
        }
        val safBtn = Button(this).apply {
            text = "Pick WhatsApp Folder (SAF Consent)"
            setOnClickListener {
                val i = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
                }
                startActivityForResult(i, REQ_SAF_WHATSAPP)
            }
        }
        val note = TextView(this).apply {
            text = "Note: Android 11–16 Scoped Storage requires explicit user folder selection. Direct push-restore into WhatsApp is not supported."
            textSize = 12f
            setPadding(0, 20, 0, 0)
        }

        root.addView(title)
        root.addView(info)
        root.addView(urlIn)
        root.addView(tokIn)
        root.addView(saveBtn)
        root.addView(safBtn)
        root.addView(note)
        setContentView(root)
    }

    private fun schedulePhotoSync() {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.UNMETERED)
            .setRequiresBatteryNotLow(true)
            .build()
        val work = PeriodicWorkRequestBuilder<PhotoSyncWorker>(1, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            "alpha_photo_sync",
            ExistingPeriodicWorkPolicy.UPDATE,
            work,
        )
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_SAF_WHATSAPP && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            val doc = DocumentFile.fromTreeUri(this, uri)
            val count = doc?.listFiles()?.size ?: 0
            Toast.makeText(this, "Folder granted ($count entries visible)", Toast.LENGTH_LONG).show()
        }
    }
}
