package org.frknkrc44.hma_oss.zygote.service

import icu.nullptr.hidemyapplist.common.Utils.getInstalledApplicationsCompat
import org.frknkrc44.hma_oss.zygote.util.Logcat.logD
import org.frknkrc44.hma_oss.zygote.util.Logcat.logE
import org.frknkrc44.hma_oss.zygote.util.ServiceUtils.binderLocalScope
import org.frknkrc44.hma_oss.zygote.util.UserManagerUtils
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Publishes the UIDs hidden from each configured app, one file per caller UID,
 * and the same list per "<user>_<package>" for isolated processes, whose UIDs
 * do not say which app they belong to.
 * The separate UID filter Zygisk module (see /uidfilter) reads these files.
 */
class UidFilterPublisher(private val service: HMAService, dataDir: String) {
    private companion object {
        const val TAG = "HMA-UidFilter"
        const val PER_USER_RANGE = 100000
        val APP_IDS = 10000..19999
        const val DELAY_MS = 1500L
    }

    private val outputDir = File(dataDir, "uid_filter")
    private val executor = Executors.newSingleThreadScheduledExecutor()
    private val pending = AtomicBoolean(false)

    /** Rebuilds the lists in background; calls made close together are merged. */
    fun schedule() {
        if (!pending.compareAndSet(false, true)) return

        executor.schedule({
            pending.set(false)

            try {
                publish()
            } catch (cause: Throwable) {
                logE(TAG, cause) { "Failed to publish UID lists" }
            }
        }, DELAY_MS, TimeUnit.MILLISECONDS)
    }

    private fun publish() {
        // UID -> every package which uses it, across all users
        val packages = mutableMapOf<Int, MutableSet<String>>()

        binderLocalScope {
            UserManagerUtils.userIds.forEach { userId ->
                service.pms.getInstalledApplicationsCompat(0L, userId).forEach {
                    packages.getOrPut(it.uid) { mutableSetOf() }.add(it.packageName)
                }
            }
        }

        val appUids = packages.keys.filter { it % PER_USER_RANGE in APP_IDS }.sorted()
        val config = service.getConfig()
        val scope = config.scope
        val lists = mutableMapOf<String, String>()

        for (callerUid in appUids) {
            val callers = packages.getValue(callerUid)
            // Turned off globally: publish nothing, so the old files are deleted below
            if (!config.uidFilterEnabled) break
            if (callers.none { it in scope }) continue
            // Apps sharing a UID share a filter, so one opt-out covers them all
            if (callers.any { scope[it]?.uidFilterOptOut == true }) continue

            // A UID is hidden only if every package of it is hidden from every caller package
            val hidden = appUids.filter { targetUid ->
                targetUid != callerUid && packages.getValue(targetUid).all { target ->
                    callers.all { caller -> service.shouldHide(caller, target) }
                }
            }

            if (hidden.isNotEmpty()) {
                val content = hidden.joinToString("\n", postfix = "\n")
                lists[callerUid.toString()] = content
                callers.forEach { lists["${callerUid / PER_USER_RANGE}_$it"] = content }
            }
        }

        outputDir.mkdirs()
        outputDir.listFiles()?.forEach { if (it.name !in lists) it.delete() }

        for ((name, content) in lists) {
            val file = File(outputDir, name)
            if (file.exists() && file.readText() == content) continue

            val temp = File(outputDir, "$name.tmp")
            temp.writeText(content)
            if (!temp.renameTo(file)) logE(TAG) { "Failed to replace ${file.path}" }
        }

        logD(TAG) { "Published ${lists.size} UID list files" }
    }
}
