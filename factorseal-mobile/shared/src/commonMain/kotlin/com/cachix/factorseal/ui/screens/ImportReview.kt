package com.cachix.factorseal.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.selection.triStateToggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.cachix.factorseal.app.FactorSeal
import com.cachix.factorseal.app.ImportSession
import com.cachix.factorseal.app.Page
import com.cachix.factorseal.app.icon
import com.cachix.factorseal.app.label
import com.cachix.factorseal.core.ImportChange
import com.cachix.factorseal.core.ImportChoice
import com.cachix.factorseal.core.ImportComparison
import com.cachix.factorseal.core.ImportItem
import com.cachix.factorseal.core.ImportValue
import com.cachix.factorseal.core.Request
import com.cachix.factorseal.core.Response
import com.cachix.factorseal.core.RetainedData
import com.cachix.factorseal.core.VaultException
import com.cachix.factorseal.resources.Res
import com.cachix.factorseal.resources.close
import com.cachix.factorseal.resources.glyph_refresh
import com.cachix.factorseal.resources.glyph_search
import com.cachix.factorseal.resources.hide
import com.cachix.factorseal.resources.icon_check
import com.cachix.factorseal.resources.icon_chevron_down
import com.cachix.factorseal.resources.icon_chevron_right
import com.cachix.factorseal.resources.icon_chevron_up
import com.cachix.factorseal.resources.icon_circle_check
import com.cachix.factorseal.resources.icon_eye
import com.cachix.factorseal.resources.icon_eye_off
import com.cachix.factorseal.resources.icon_inbox
import com.cachix.factorseal.resources.icon_minus
import com.cachix.factorseal.resources.icon_plus
import com.cachix.factorseal.resources.import_action
import com.cachix.factorseal.resources.import_added
import com.cachix.factorseal.resources.import_all_current
import com.cachix.factorseal.resources.import_another
import com.cachix.factorseal.resources.import_changed
import com.cachix.factorseal.resources.import_changed_archived
import com.cachix.factorseal.resources.import_changed_favorite
import com.cachix.factorseal.resources.import_changed_folder
import com.cachix.factorseal.resources.import_changed_kind
import com.cachix.factorseal.resources.import_changed_notes
import com.cachix.factorseal.resources.import_changed_other
import com.cachix.factorseal.resources.import_changed_source
import com.cachix.factorseal.resources.import_changed_summary
import com.cachix.factorseal.resources.import_changed_tags
import com.cachix.factorseal.resources.import_changed_title
import com.cachix.factorseal.resources.import_choose_another
import com.cachix.factorseal.resources.import_complete
import com.cachix.factorseal.resources.import_current
import com.cachix.factorseal.resources.import_empty
import com.cachix.factorseal.resources.import_empty_value
import com.cachix.factorseal.resources.import_field_types
import com.cachix.factorseal.resources.import_incoming
import com.cachix.factorseal.resources.import_items
import com.cachix.factorseal.resources.import_new
import com.cachix.factorseal.resources.import_no_matches
import com.cachix.factorseal.resources.import_other_data
import com.cachix.factorseal.resources.import_passkeys
import com.cachix.factorseal.resources.import_password_history
import com.cachix.factorseal.resources.import_replaced
import com.cachix.factorseal.resources.import_reprompt
import com.cachix.factorseal.resources.import_saving
import com.cachix.factorseal.resources.import_search
import com.cachix.factorseal.resources.import_selected
import com.cachix.factorseal.resources.import_show_items
import com.cachix.factorseal.resources.import_skipped
import com.cachix.factorseal.resources.import_up_to_date
import com.cachix.factorseal.resources.import_website_matching
import com.cachix.factorseal.resources.restore_action
import com.cachix.factorseal.resources.restore_another
import com.cachix.factorseal.resources.restore_complete
import com.cachix.factorseal.resources.restore_saving
import com.cachix.factorseal.resources.restore_selected
import com.cachix.factorseal.resources.reveal
import com.cachix.factorseal.resources.review_import
import com.cachix.factorseal.resources.review_restore
import com.cachix.factorseal.ui.components.Back
import com.cachix.factorseal.ui.components.Banner
import com.cachix.factorseal.ui.components.Button
import com.cachix.factorseal.ui.components.ButtonSize
import com.cachix.factorseal.ui.components.CheckboxMark
import com.cachix.factorseal.ui.components.Divider
import com.cachix.factorseal.ui.components.Icon
import com.cachix.factorseal.ui.components.IconButton
import com.cachix.factorseal.ui.components.IconTile
import com.cachix.factorseal.ui.components.PageHeader
import com.cachix.factorseal.ui.components.Spinner
import com.cachix.factorseal.ui.components.Text
import com.cachix.factorseal.ui.components.TextInput
import com.cachix.factorseal.ui.components.Variant
import com.cachix.factorseal.ui.theme.Semibold
import com.cachix.factorseal.ui.theme.Shapes
import com.cachix.factorseal.ui.theme.Theme
import com.cachix.factorseal.ui.theme.Type
import org.jetbrains.compose.resources.DrawableResource
import org.jetbrains.compose.resources.pluralStringResource
import org.jetbrains.compose.resources.stringResource

private const val SEARCH_THRESHOLD = 10

private enum class ReviewGroup { New, Changed, Current }

private val ImportItem.group: ReviewGroup
    get() = when {
        !existing -> ReviewGroup.New
        changes.isEmpty() -> ReviewGroup.Current
        else -> ReviewGroup.Changed
    }

private val ImportItem.comparable: Boolean
    get() = group == ReviewGroup.Changed && changes.any { it.type != "source" }

private fun ReviewGroup.choice(selected: Boolean): ImportChoice = when {
    !selected || this == ReviewGroup.Current -> ImportChoice.Skip
    this == ReviewGroup.Changed -> ImportChoice.Replace
    else -> ImportChoice.Add
}

@Composable
private fun ReviewGroup.label(): String = stringResource(
    when (this) {
        ReviewGroup.New -> Res.string.import_new
        ReviewGroup.Changed -> Res.string.import_changed
        ReviewGroup.Current -> Res.string.import_up_to_date
    },
)

@Composable
fun RetainedData.label(): String = stringResource(
    when (this) {
        RetainedData.Passkeys -> Res.string.import_passkeys
        RetainedData.PasswordHistory -> Res.string.import_password_history
        RetainedData.WebsiteMatching -> Res.string.import_website_matching
        RetainedData.PasswordReprompt -> Res.string.import_reprompt
        RetainedData.FieldTypes -> Res.string.import_field_types
        RetainedData.Other -> Res.string.import_other_data
    },
)

@Composable
private fun ImportChange.label(): String = if (type == "field") {
    field.orEmpty()
} else {
    stringResource(
        when (type) {
            "title" -> Res.string.import_changed_title
            "kind" -> Res.string.import_changed_kind
            "notes" -> Res.string.import_changed_notes
            "folder" -> Res.string.import_changed_folder
            "tags" -> Res.string.import_changed_tags
            "favorite" -> Res.string.import_changed_favorite
            "archived" -> Res.string.import_changed_archived
            "source" -> Res.string.import_changed_source
            else -> Res.string.import_changed_other
        },
    )
}

@Composable
private fun ImportItem.subtitle(): String = if (group == ReviewGroup.Changed) {
    val shown = changes.filter { it.type != "source" }.ifEmpty { listOf(ImportChange("source")) }
    stringResource(Res.string.import_changed_summary, shown.map { it.label() }.distinct().joinToString(", "))
} else {
    listOfNotNull(username, website).firstOrNull { it.isNotBlank() } ?: stringResource(kind.label())
}

@Composable
fun ImportReviewPage(
    app: FactorSeal,
    session: ImportSession,
    backup: Boolean,
    busy: Boolean,
    onCancel: () -> Unit,
    onCommit: (List<ImportChoice>) -> Unit,
) {
    val review = session.review
    val items = review.items
    val choices = session.choices
    val expanded = remember(review.review) { mutableStateListOf<Int>() }
    var showCurrent by remember(review.review) { mutableStateOf(false) }
    val search = session.search
    val query = search.text.toString().trim()
    val order = remember(review.review) { items.indices.sortedBy { items[it].title.lowercase() } }
    val visible = remember(review.review, query) {
        order.filter { index ->
            val item = items[index]
            listOfNotNull(item.title, item.username, item.website).any { it.contains(query, ignoreCase = true) }
        }
    }
    val selected = choices.count { it != ImportChoice.Skip }
    val dim = Modifier.alpha(if (busy) 0.5f else 1f)
    val firstGroup = ReviewGroup.entries.firstOrNull { group -> visible.any { items[it].group == group } }
    Back { if (!busy) onCancel() }
    MainPage {
        BackRow(app, onBack = { if (!busy) onCancel() })
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 24.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(if (backup) Res.string.review_restore else Res.string.review_import), style = Type.title)
            session.name?.let { Text(it, color = Theme.colors.mutedForeground, maxLines = 1) }
        }
        when {
            items.isEmpty() -> {
                ImportMessage(Res.drawable.icon_inbox, stringResource(Res.string.import_empty), Modifier.weight(1f))
                ImportFooter { Button(stringResource(Res.string.import_choose_another), onCancel, Modifier.fillMaxWidth(), size = ButtonSize.Large) }
            }

            items.all { it.group == ReviewGroup.Current } -> {
                ImportMessage(Res.drawable.icon_circle_check, stringResource(Res.string.import_all_current), Modifier.weight(1f))
                ImportFooter { Button(stringResource(Res.string.close), onCancel, Modifier.fillMaxWidth(), size = ButtonSize.Large) }
            }

            else -> {
                LazyColumn(Modifier.weight(1f).fillMaxWidth(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 16.dp)) {
                    if (items.size > SEARCH_THRESHOLD) {
                        item {
                            TextInput(
                                search,
                                placeholder = stringResource(Res.string.import_search, items.size),
                                keyboard = KeyboardOptions.Default,
                                modifier = Modifier.fillMaxWidth().padding(bottom = 16.dp),
                                leading = { Icon(Res.drawable.glyph_search, size = 16.dp, tint = Theme.colors.mutedForeground) },
                            )
                        }
                    }
                    if (visible.isEmpty()) {
                        item {
                            Text(
                                stringResource(Res.string.import_no_matches, query),
                                Modifier.fillMaxWidth().padding(vertical = 48.dp),
                                color = Theme.colors.mutedForeground,
                                align = TextAlign.Center,
                            )
                        }
                    }
                    ReviewGroup.entries.forEach { group ->
                        val members = visible.filter { items[it].group == group }
                        if (members.isEmpty()) return@forEach
                        item(key = group) {
                            Column(dim.padding(top = if (group == firstGroup) 0.dp else 20.dp)) {
                                if (group == ReviewGroup.Current) {
                                    CurrentHeader(members.size, showCurrent) { showCurrent = !showCurrent }
                                } else {
                                    val count = members.count { choices[it] != ImportChoice.Skip }
                                    GroupHeader(group.label(), members.size, count, enabled = !busy) {
                                        val choice = group.choice(count < members.size)
                                        members.forEach { choices[it] = choice }
                                    }
                                }
                                Divider()
                            }
                        }
                        if (group != ReviewGroup.Current || showCurrent) {
                            items(members, key = { it }) { index ->
                                val item = items[index]
                                val open = index in expanded
                                ImportRow(
                                    item = item,
                                    selected = choices[index] != ImportChoice.Skip,
                                    open = open,
                                    enabled = !busy,
                                    modifier = dim,
                                    onSelect = { choices[index] = item.group.choice(it) },
                                    onOpen = { if (open) expanded.remove(index) else expanded.add(index) },
                                ) {
                                    ImportItemDetails(app, review.review, index, busy)
                                }
                            }
                        }
                    }
                }
                ImportFooter {
                    Button(
                        when {
                            busy -> stringResource(if (backup) Res.string.restore_saving else Res.string.import_saving)
                            selected == 0 -> stringResource(if (backup) Res.string.restore_action else Res.string.import_action)
                            else -> pluralStringResource(if (backup) Res.plurals.restore_selected else Res.plurals.import_selected, selected, selected)
                        },
                        onClick = { onCommit(choices.toList()) },
                        modifier = Modifier.fillMaxWidth(),
                        variant = Variant.Primary,
                        loading = busy,
                        size = ButtonSize.Large,
                        enabled = selected > 0 && !busy,
                    )
                }
            }
        }
    }
}

@Composable
private fun ImportFooter(content: @Composable () -> Unit) {
    Divider()
    Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

@Composable
private fun ImportMessage(
    icon: DrawableResource,
    title: String,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier.fillMaxWidth().padding(horizontal = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
    ) {
        Icon(icon, size = 40.dp)
        Text(title, style = Type.lead, weight = Semibold, align = TextAlign.Center)
    }
}

@Composable
private fun GroupHeader(
    label: String,
    total: Int,
    selected: Int,
    enabled: Boolean,
    onToggle: () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 48.dp)
            .triStateToggleable(
                state = when (selected) {
                    0 -> ToggleableState.Off
                    total -> ToggleableState.On
                    else -> ToggleableState.Indeterminate
                },
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                enabled = enabled,
                role = Role.Checkbox,
                onClick = onToggle,
            ),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CheckboxMark(selected == total, mixed = selected in 1 until total)
        Text(label, weight = Semibold)
        Text(total.toString(), color = Theme.colors.mutedForeground)
    }
}

@Composable
private fun CurrentHeader(
    total: Int,
    open: Boolean,
    onToggle: () -> Unit,
) {
    Row(
        Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 48.dp)
            .clickable(remember { MutableInteractionSource() }, indication = null, role = Role.Button, onClick = onToggle),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(if (open) Res.drawable.icon_chevron_down else Res.drawable.icon_chevron_right, size = 18.dp, tint = Theme.colors.mutedForeground)
        Text(ReviewGroup.Current.label(), weight = Semibold)
        Text(total.toString(), color = Theme.colors.mutedForeground)
    }
}

@Composable
private fun ImportRow(
    item: ImportItem,
    selected: Boolean,
    open: Boolean,
    enabled: Boolean,
    modifier: Modifier,
    onSelect: (Boolean) -> Unit,
    onOpen: () -> Unit,
    details: @Composable () -> Unit,
) {
    val current = item.group == ReviewGroup.Current
    val comparable = item.comparable
    Column(modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier
                    .width(30.dp)
                    .height(56.dp)
                    .then(
                        if (current) {
                            Modifier
                        } else {
                            Modifier
                                .toggleable(selected, remember { MutableInteractionSource() }, indication = null, enabled = enabled, role = Role.Checkbox, onValueChange = onSelect)
                                .semantics { contentDescription = item.title }
                        },
                    ),
                contentAlignment = Alignment.CenterStart,
            ) {
                if (current) Icon(Res.drawable.icon_check, size = 18.dp, tint = Theme.colors.mutedForeground) else CheckboxMark(selected)
            }
            Row(
                Modifier
                    .weight(1f)
                    .defaultMinSize(minHeight = 56.dp)
                    .clickable(remember { MutableInteractionSource() }, indication = null, enabled = enabled && !current, role = Role.Button) {
                        if (comparable) onOpen() else onSelect(!selected)
                    },
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconTile(item.kind.icon(), size = 32.dp)
                Column(Modifier.weight(1f)) {
                    Text(item.title, weight = Semibold, maxLines = 1)
                    Text(item.subtitle(), style = Type.caption, color = Theme.colors.mutedForeground, maxLines = 1)
                }
                if (comparable) Icon(if (open) Res.drawable.icon_chevron_up else Res.drawable.icon_chevron_down, size = 18.dp, tint = Theme.colors.mutedForeground)
            }
        }
        if (comparable && open) Box(Modifier.padding(start = 74.dp, bottom = 12.dp)) { details() }
        Divider()
    }
}

@Composable
private fun ImportItemDetails(app: FactorSeal, review: Long, index: Int, busy: Boolean) {
    var revealed by remember(review, index) { mutableStateOf(emptyList<Int>()) }
    var details by remember(review, index) { mutableStateOf<List<ImportComparison>?>(null) }
    var error by remember(review, index) { mutableStateOf<String?>(null) }
    var loading by remember(review, index) { mutableStateOf(true) }
    LaunchedEffect(review, index, revealed) {
        loading = true
        error = null
        try {
            details = app.call<Response.ImportDetails>(Request.ImportDetails(review, index, revealed)).comparisons
        } catch (failure: VaultException) {
            error = failure.message
        } finally {
            loading = false
        }
    }
    val shown = details.orEmpty().withIndex().filter { it.value.change.type != "source" }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (details == null && loading) Spinner()
        error?.let { Banner(it) }
        if (shown.isNotEmpty()) {
            ImportSide(stringResource(Res.string.import_current), Theme.colors.muted) {
                shown.forEach { (_, comparison) -> ImportSideRow(comparison.change.label(), comparison.current) }
            }
            ImportSide(stringResource(Res.string.import_incoming), Theme.colors.secondary) {
                shown.forEach { (position, comparison) ->
                    val concealed = (comparison.current.concealed || comparison.incoming.concealed) && (comparison.current.filled || comparison.incoming.filled)
                    val visible = position in revealed
                    ImportSideRow(comparison.change.label(), comparison.incoming) {
                        if (concealed) {
                            IconButton(
                                if (visible) Res.drawable.icon_eye_off else Res.drawable.icon_eye,
                                stringResource(if (visible) Res.string.hide else Res.string.reveal),
                                onClick = {
                                    details = details?.map { row -> row.copy(current = if (row.current.concealed) row.current.copy(value = null) else row.current, incoming = if (row.incoming.concealed) row.incoming.copy(value = null) else row.incoming) }
                                    revealed = if (visible) revealed - position else revealed + position
                                },
                                size = ButtonSize.XSmall,
                                enabled = !busy && !loading,
                                tint = Theme.colors.mutedForeground,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ImportSide(
    title: String,
    color: Color,
    content: @Composable () -> Unit,
) {
    Column(Modifier.fillMaxWidth().background(color, Shapes.tile).padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(title, style = Type.caption, color = Theme.colors.mutedForeground, weight = Semibold)
        content()
    }
}

@Composable
private fun ImportSideRow(
    label: String,
    value: ImportValue,
    trailing: @Composable () -> Unit = {},
) {
    Row(Modifier.fillMaxWidth().defaultMinSize(minHeight = 28.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.width(72.dp), style = Type.caption, color = Theme.colors.mutedForeground, maxLines = 1)
        Text(
            value.value ?: if (value.filled) MASK else stringResource(Res.string.import_empty_value),
            Modifier.weight(1f),
            color = if (value.value == null && !value.filled) Theme.colors.mutedForeground else Theme.colors.foreground,
            maxLines = 1,
        )
        trailing()
    }
}

@Composable
fun ImportCompletePage(app: FactorSeal, result: Response.Imported, name: String?, backup: Boolean, onAnother: () -> Unit) {
    MainPage {
        BackRow(app)
        Column(Modifier.weight(1f).fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 24.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
            PageHeader(Res.drawable.icon_circle_check, stringResource(if (backup) Res.string.restore_complete else Res.string.import_complete), detail = name)
            Column(Modifier.fillMaxWidth()) {
                Divider()
                ImportFact(Res.drawable.icon_plus, stringResource(Res.string.import_added), result.added)
                ImportFact(Res.drawable.glyph_refresh, stringResource(Res.string.import_replaced), result.replaced)
                ImportFact(Res.drawable.icon_minus, stringResource(Res.string.import_skipped), result.skipped + result.kept)
            }
        }
        ImportFooter {
            Button(stringResource(Res.string.import_show_items), { app.replace(Page.Personal) }, Modifier.fillMaxWidth(), variant = Variant.Primary, size = ButtonSize.Large)
            Button(stringResource(if (backup) Res.string.restore_another else Res.string.import_another), onAnother, Modifier.fillMaxWidth(), size = ButtonSize.Large)
        }
    }
}

@Composable
private fun ImportFact(icon: DrawableResource, label: String, count: Int) {
    if (count == 0) return
    Row(Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, tint = Theme.colors.mutedForeground)
        Text(label, Modifier.weight(1f), color = Theme.colors.mutedForeground)
        Text(pluralStringResource(Res.plurals.import_items, count, count))
    }
    Divider()
}
