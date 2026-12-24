package com.aarush.cratepro

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.documentfile.provider.DocumentFile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val AtelierCanvas = Color(0xFFF7F7F5)
private val AtelierSurface = Color(0xFFFFFFFF)
private val AtelierSubtle = Color(0xFFEFECE6)
private val AtelierInk = Color(0xFF18181B)
private val AtelierMuted = Color(0xFF52525B)
private val AtelierHairline = Color(0xFFE4E4DF)
private val AtelierForest = Color(0xFF1B4D3E)
private val AtelierDanger = Color(0xFFB91C1C)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val vault = ByokVault(applicationContext)
        setContent {
            MaterialTheme(
                colorScheme = lightColorScheme(
                    primary = AtelierForest,
                    background = AtelierCanvas,
                    surface = AtelierSurface,
                    onBackground = AtelierInk,
                    onSurface = AtelierInk,
                    error = AtelierDanger
                )
            ) {
                CrateProMobileApp(vault)
            }
        }
    }
}

@Composable
fun CrateProMobileApp(vault: ByokVault) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedTab by remember { mutableIntStateOf(0) }
    var folderUri by remember { mutableStateOf<Uri?>(null) }
    var files by remember { mutableStateOf<List<MobileFileItem>>(emptyList()) }
    var groups by remember { mutableStateOf<List<MobileCompareGroup>>(emptyList()) }
    var statusBanner by remember { mutableStateOf("Pick Downloads or Documents to start instant offline X-Ray.") }
    val proposals = remember { mutableStateMapOf<Uri, AiProposal>() }

    fun rescan(uri: Uri) {
        scope.launch {
            statusBanner = "Scanning & computing visual X-Ray..."
            val scanned = withContext(Dispatchers.IO) {
                val tree = DocumentFile.fromTreeUri(context, uri)
                if (tree != null) VisualXray.scanFolder(context.contentResolver, tree) else emptyList()
            }
            files = scanned
            groups = VisualXray.groupComparisons(scanned)
            statusBanner = "Scanned ${scanned.size} files · ${groups.size} compare groups"
        }
    }

    val folderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            try {
                context.contentResolver.takePersistableUriPermission(uri, flags)
            } catch (_: SecurityException) {
            }
            folderUri = uri
            rescan(uri)
        }
    }

    Scaffold(
        containerColor = AtelierCanvas,
        topBar = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(AtelierSurface)
                    .padding(horizontal = 16.dp, vertical = 14.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Crate Pro Mobile", fontWeight = FontWeight.Bold, color = AtelierInk)
                        Text(statusBanner, style = MaterialTheme.typography.bodySmall, color = AtelierMuted)
                    }
                    Button(
                        onClick = { folderPicker.launch(null) },
                        colors = ButtonDefaults.buttonColors(containerColor = AtelierForest)
                    ) {
                        Text("Pick Folder")
                    }
                }
                Spacer(Modifier.height(10.dp))
                TabRow(selectedTabIndex = selectedTab, containerColor = AtelierSurface) {
                    Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("X-Ray (${files.size})") })
                    Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Compare (${groups.size})") })
                    Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("BYOK Vault") })
                }
            }
        }
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(14.dp)
        ) {
            when (selectedTab) {
                0 -> XrayListTab(
                    files = files,
                    proposals = proposals,
                    onExplain = { item ->
                        scope.launch {
                            statusBanner = "Explaining ${item.name}..."
                            try {
                                val prop = withContext(Dispatchers.IO) { ByokClient.explainAndSuggest(item, vault) }
                                proposals[item.uri] = prop
                                statusBanner = "Explained via ${prop.source}"
                            } catch (e: Exception) {
                                statusBanner = "AI error: ${e.message}"
                            }
                        }
                    },
                    onRename = { item, newName ->
                        val doc = DocumentFile.fromSingleUri(context, item.uri)
                        if (doc != null && doc.renameTo(newName)) {
                            statusBanner = "Renamed to $newName"
                            folderUri?.let { rescan(it) }
                        } else {
                            statusBanner = "Rename failed on provider"
                        }
                    },
                    onDelete = { item ->
                        val doc = DocumentFile.fromSingleUri(context, item.uri)
                        if (doc != null && doc.delete()) {
                            statusBanner = "Removed ${item.name}"
                            folderUri?.let { rescan(it) }
                        }
                    }
                )
                1 -> CompareGroupsTab(
                    groups = groups,
                    onDelete = { item ->
                        val doc = DocumentFile.fromSingleUri(context, item.uri)
                        if (doc != null && doc.delete()) {
                            statusBanner = "Removed duplicate ${item.name}"
                            folderUri?.let { rescan(it) }
                        }
                    }
                )
                2 -> VaultSettingsTab(vault) { msg -> statusBanner = msg }
            }
        }
    }
}

@Composable
private fun XrayListTab(
    files: List<MobileFileItem>,
    proposals: Map<Uri, AiProposal>,
    onExplain: (MobileFileItem) -> Unit,
    onRename: (MobileFileItem, String) -> Unit,
    onDelete: (MobileFileItem) -> Unit
) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        items(files, key = { it.uri.toString() }) { item ->
            val prop = proposals[item.uri]
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(AtelierSurface)
                    .border(1.dp, AtelierHairline, RoundedCornerShape(8.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (item.thumbnail != null) {
                        Image(
                            bitmap = item.thumbnail.asImageBitmap(),
                            contentDescription = item.name,
                            modifier = Modifier.size(56.dp).clip(RoundedCornerShape(6.dp)),
                            contentScale = ContentScale.Crop
                        )
                    } else {
                        Box(
                            modifier = Modifier.size(56.dp).clip(RoundedCornerShape(6.dp)).background(AtelierSubtle),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(item.ext.removePrefix(".").uppercase().take(4).ifEmpty { "FILE" }, fontWeight = FontWeight.Bold)
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(item.name, fontWeight = FontWeight.SemiBold, color = AtelierInk)
                        Text("${item.badge} · ${item.dateIso}", style = MaterialTheme.typography.bodySmall, color = AtelierMuted)
                    }
                }
                Text(prop?.plainSummary ?: item.localSummary, style = MaterialTheme.typography.bodySmall, color = AtelierMuted)
                if (prop != null) {
                    Text(
                        "Suggested: ${prop.proposedFilename}",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = AtelierForest
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onExplain(item) }) { Text("Explain & Name") }
                    if (prop != null) {
                        Button(
                            onClick = { onRename(item, prop.proposedFilename) },
                            colors = ButtonDefaults.buttonColors(containerColor = AtelierForest)
                        ) { Text("Apply") }
                    }
                    OutlinedButton(
                        onClick = { onDelete(item) },
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = AtelierDanger)
                    ) { Text("Remove") }
                }
            }
        }
    }
}

@Composable
private fun CompareGroupsTab(groups: List<MobileCompareGroup>, onDelete: (MobileFileItem) -> Unit) {
    if (groups.isEmpty()) {
        Text("No duplicate or visually similar files detected yet.", color = AtelierMuted)
        return
    }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        items(groups, key = { it.id }) { grp ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(AtelierSurface)
                    .border(1.dp, AtelierHairline, RoundedCornerShape(8.dp))
                    .padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(grp.reason, fontWeight = FontWeight.SemiBold, color = AtelierInk)
                grp.files.forEach { file ->
                    val isKeep = file.uri == grp.recommendedKeepUri
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(6.dp))
                            .background(if (isKeep) Color(0xFFE6F0EC) else AtelierCanvas)
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(file.name, fontWeight = FontWeight.Medium)
                            Text(if (isKeep) "Recommended Keep" else file.localSummary, style = MaterialTheme.typography.bodySmall, color = AtelierMuted)
                        }
                        if (!isKeep) {
                            OutlinedButton(
                                onClick = { onDelete(file) },
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = AtelierDanger)
                            ) { Text("Remove") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultSettingsTab(vault: ByokVault, onSaved: (String) -> Unit) {
    var provider by remember { mutableStateOf(vault.activeProvider()) }
    var model by remember { mutableStateOf(vault.activeModel()) }
    var localUrl by remember { mutableStateOf(vault.localBaseUrl()) }
    var keyInput by remember { mutableStateOf("") }
    var shield by remember { mutableStateOf(vault.shieldEnabled()) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(AtelierSurface)
            .border(1.dp, AtelierHairline, RoundedCornerShape(8.dp))
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Android Keystore BYOK Vault", fontWeight = FontWeight.Bold)
        Text("Supports gemini, groq, openrouter, or openai_compat (Local AI Studio on 127.0.0.1).", style = MaterialTheme.typography.bodySmall, color = AtelierMuted)
        OutlinedTextField(value = provider, onValueChange = { provider = it }, label = { Text("Provider (gemini / groq / openrouter / openai_compat)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = model, onValueChange = { model = it }, label = { Text("Model ID") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = localUrl, onValueChange = { localUrl = it }, label = { Text("Local AI Studio / Ollama URL (127.0.0.1)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = keyInput, onValueChange = { keyInput = it }, label = { Text("API Key (leave blank to keep saved)") }, modifier = Modifier.fillMaxWidth())
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Text("Sensitive Docs Shield")
            Switch(checked = shield, onCheckedChange = { shield = it })
        }
        Button(
            onClick = {
                if (keyInput.isNotBlank()) vault.saveKey(provider, keyInput)
                vault.saveSettings(provider, model, localUrl, shield)
                keyInput = ""
                onSaved("BYOK settings encrypted in Android Keystore")
            },
            colors = ButtonDefaults.buttonColors(containerColor = AtelierForest)
        ) {
            Text("Save to Android Keystore")
        }
    }
}
