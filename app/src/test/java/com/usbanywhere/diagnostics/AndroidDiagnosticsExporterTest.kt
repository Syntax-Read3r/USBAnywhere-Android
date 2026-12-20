package com.usbanywhere.diagnostics

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

class AndroidDiagnosticsExporterTest {

    private fun sample() = DiagnosticSnapshot(
            appName = "USBAnywhere",
            appVersion = "3.5.5",
            versionCode = 12,
            deviceModel = "TestDevice",
            androidVersion = "14",
            sdkInt = 34,
            serverPort = 3240,
            sunshinePort = 47989,
            bindAddress = "",
            isRootAvailable = false,
            esports8000Hz = true,
            keepAwake = true,
            autostartOnBoot = false,
            autostartOnUsb = false,
            kioskMode = false,
            usbDevicesSummary = listOf("34A4:0001 | /dev/bus/usb/001/002 | Dream Air"),
            appLogs = listOf("[12:00:00.000] Server initialized"),
            logcatLines = listOf("I/UsbIp: ready")
        )

    @Test
    fun secureSummaryOmitsDeviceAndLogMetadataInClipboardAndEveryArchiveEntry() {
        val snapshot = AndroidDiagnosticsExporter.secureSummary(sample().copy(bindAddress = "192.0.2.1"))
        val archive = File.createTempFile("secure-summary", ".zip")
        try {
            AndroidDiagnosticsExporter.createDiagnosticZip(archive, snapshot)
            val texts = ZipFile(archive).use { zip ->
                zip.entries().asSequence().map { entry ->
                    zip.getInputStream(entry).bufferedReader().use { it.readText() }
                }.toList()
            } + AndroidDiagnosticsExporter.buildSummaryText(snapshot)
            for (text in texts) {
                for (marker in listOf("192.0.2.1", "TestDevice", "Dream Air", "34A4:0001", "Server initialized", "I/UsbIp")) {
                    assertFalse(text.contains(marker))
                }
            }
        } finally {
            archive.delete()
        }
    }

    @Test
    fun buildSummaryAndCreateZip_producesValidUtf8Archive() {
        val snapshot = sample()
        val summary = AndroidDiagnosticsExporter.buildSummaryText(snapshot)
        assertTrue(summary.contains("USBAnywhere Android Diagnostic Report"))
        assertTrue(summary.contains("3.5.5"))
        assertTrue(summary.contains("34A4:0001"))

        val tempZip = File.createTempFile("usbanywhere_android_diag_", ".zip")
        try {
            val out = AndroidDiagnosticsExporter.createDiagnosticZip(tempZip, snapshot)
            assertTrue(out.exists())
            assertTrue(out.length() > 100L)

            ZipFile(out).use { zip ->
                val summaryEntry = zip.getEntry("summary.txt")
                val appLogsEntry = zip.getEntry("app_logs.txt")
                val logcatEntry = zip.getEntry("logcat.txt")
                assertNotNull(summaryEntry)
                assertNotNull(appLogsEntry)
                assertNotNull(logcatEntry)

                val zipSummary = zip.getInputStream(summaryEntry).bufferedReader(Charsets.UTF_8).readText()
                assertTrue(zipSummary.contains("Dream Air"))
                assertFalse(zipSummary.isBlank())

                val fingerprintEntry = zip.getEntry("hardware_fingerprint.json")
                assertNotNull(fingerprintEntry)
            }
        } finally {
            tempZip.delete()
        }
    }

    @Test
    fun createDiagnosticZip_includesRedactedHardwareFingerprintJson() {
        val snapshot = DiagnosticSnapshot(
            appName = "USBAnywhere",
            appVersion = "3.6.0",
            versionCode = 16,
            deviceModel = "Pixel 9",
            androidVersion = "16",
            sdkInt = 36,
            serverPort = 3240,
            sunshinePort = 47989,
            bindAddress = "",
            isRootAvailable = false,
            esports8000Hz = false,
            keepAwake = true,
            autostartOnBoot = false,
            autostartOnUsb = false,
            kioskMode = false,
            usbDevicesSummary = listOf(
                "34A4:0001 | /dev/bus/usb/001/002 | Dream Air | serial=ABC123456 | host=shield.local | 192.168.1.41"
            ),
            appLogs = emptyList(),
            logcatLines = emptyList()
        )

        val tempZip = File.createTempFile("usbanywhere_android_fp_", ".zip")
        try {
            val out = AndroidDiagnosticsExporter.createDiagnosticZip(tempZip, snapshot)
            ZipFile(out).use { zip ->
                val entry = zip.getEntry("hardware_fingerprint.json")
                assertNotNull(entry)
                val json = zip.getInputStream(entry).bufferedReader(Charsets.UTF_8).readText()
                assertTrue(json.contains("\"app_version\": \"3.6.0\""))
                assertTrue(json.contains("\"android_sdk\": 36"))
                assertTrue(json.contains("\"device_model\": \"Pixel 9\""))
                assertTrue(json.contains("\"usb_devices\""))
                assertTrue(json.contains("34A4:0001"))
                assertTrue(json.contains("Dream Air"))
                assertFalse(json.contains("/dev/bus/usb/001/002"))
                assertFalse(json.contains("ABC123456"))
                assertFalse(json.contains("shield.local"))
                assertFalse(json.contains("192.168.1.41"))
            }
        } finally {
            tempZip.delete()
        }
    }
}
