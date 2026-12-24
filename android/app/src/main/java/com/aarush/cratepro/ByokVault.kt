package com.aarush.cratepro

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

class ByokVault(context: Context) {
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "crate_pro_byok_vault",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun saveKey(provider: String, secretValue: String) {
        val clean = provider.trim().lowercase()
        if (secretValue.isBlank()) {
            prefs.edit().remove("key_$clean").apply()
        } else {
            prefs.edit().putString("key_$clean", secretValue.trim()).apply()
        }
    }

    fun getKey(provider: String): String {
        return prefs.getString("key_${provider.trim().lowercase()}", "") ?: ""
    }

    fun saveSettings(provider: String, model: String, localBaseUrl: String, shieldEnabled: Boolean) {
        prefs.edit()
            .putString("active_provider", provider)
            .putString("active_model", model)
            .putString("local_base_url", localBaseUrl)
            .putBoolean("shield_enabled", shieldEnabled)
            .apply()
    }

    fun activeProvider(): String = prefs.getString("active_provider", "gemini") ?: "gemini"
    fun activeModel(): String = prefs.getString("active_model", "gemini-3.1-flash-lite") ?: "gemini-3.1-flash-lite"
    fun localBaseUrl(): String = prefs.getString("local_base_url", "http://127.0.0.1:8080/v1") ?: "http://127.0.0.1:8080/v1"
    fun shieldEnabled(): Boolean = prefs.getBoolean("shield_enabled", true)
}
