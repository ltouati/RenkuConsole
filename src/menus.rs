// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::i18n::Catalog;
use crate::recent::RecentLogs;
use renku_kit::{MenuItem, TopMenu};

/// Unified command enum shared by the native Haiku menu bar and keyboard shortcuts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleCmd {
    OpenFile,
    OpenRecent(usize),
    ClearRecent,
    ExportText,
    ExportJsonLines,
    PageSetup,
    Print,
    Quit,
    CopyEntry,
    CopyRawLine,
    CopyAllFiltered,
    FocusSearch,
    ClearFilters,
    ToggleSidebar,
    ToggleInspector,
    JumpToLive,
    ToggleStreaming,
    InsertMarker,
    ReloadSource,
    ClearBuffer,
}

/// Menu layout plus direct lookup tables mapping `(menu_idx, item_idx)` and
/// `(menu_idx, item_idx, sub_idx)` to [`ConsoleCmd`].
pub struct ConsoleMenuSpec {
    pub menus: Vec<TopMenu>,
    pub item_cmds: Vec<Vec<Option<ConsoleCmd>>>,
    pub sub_cmds: Vec<Vec<Vec<Option<ConsoleCmd>>>>,
}

pub struct ConsoleMenuState {
    pub has_selection: bool,
    pub has_filtered: bool,
    pub filter_active: bool,
    pub show_sidebar: bool,
    pub show_inspector: bool,
    pub streaming: bool,
    pub can_stream: bool,
    pub can_jump_live: bool,
    pub printing: bool,
}

pub fn build_console_menus(
    catalog: &Catalog,
    recent: &RecentLogs,
    st: &ConsoleMenuState,
) -> ConsoleMenuSpec {
    // File -> Open Recent submenu
    let mut recent_items = Vec::new();
    let mut recent_cmds = Vec::new();
    if recent.is_empty() {
        recent_items.push(MenuItem::disabled(catalog.tr("No Recent Files")));
        recent_cmds.push(None);
    } else {
        for (idx, label) in recent.display_labels().into_iter().enumerate() {
            recent_items.push(MenuItem::action(label));
            recent_cmds.push(Some(ConsoleCmd::OpenRecent(idx)));
        }
        recent_items.push(MenuItem::Separator);
        recent_cmds.push(None);
        recent_items.push(MenuItem::action(catalog.tr("Clear Recent")));
        recent_cmds.push(Some(ConsoleCmd::ClearRecent));
    }

    let file_entries: Vec<(MenuItem, Option<ConsoleCmd>, Vec<Option<ConsoleCmd>>)> = vec![
        (
            MenuItem::action(catalog.tr("Open…")).with_shortcut("Alt+O"),
            Some(ConsoleCmd::OpenFile),
            Vec::new(),
        ),
        (
            MenuItem::submenu(catalog.tr("Open Recent"), recent_items),
            None,
            recent_cmds,
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Export as Plain Text…"))
                .with_shortcut("Alt+E")
                .with_enabled(st.has_filtered),
            Some(ConsoleCmd::ExportText),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Export Structured Log…")).with_enabled(st.has_filtered),
            Some(ConsoleCmd::ExportJsonLines),
            Vec::new(),
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Page Setup…")).with_enabled(!st.printing),
            Some(ConsoleCmd::PageSetup),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Print…"))
                .with_shortcut("Alt+P")
                .with_enabled(st.has_filtered && !st.printing),
            Some(ConsoleCmd::Print),
            Vec::new(),
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Quit")).with_shortcut("Alt+Q"),
            Some(ConsoleCmd::Quit),
            Vec::new(),
        ),
    ];

    let edit_entries: Vec<(MenuItem, Option<ConsoleCmd>, Vec<Option<ConsoleCmd>>)> = vec![
        (
            MenuItem::action(catalog.tr("Copy Entry"))
                .with_shortcut("Alt+C")
                .with_enabled(st.has_selection),
            Some(ConsoleCmd::CopyEntry),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Copy Raw Line")).with_enabled(st.has_selection),
            Some(ConsoleCmd::CopyRawLine),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Copy All Filtered")).with_enabled(st.has_filtered),
            Some(ConsoleCmd::CopyAllFiltered),
            Vec::new(),
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Find…")).with_shortcut("Alt+F"),
            Some(ConsoleCmd::FocusSearch),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Clear Filters")).with_enabled(st.filter_active),
            Some(ConsoleCmd::ClearFilters),
            Vec::new(),
        ),
    ];

    let view_entries: Vec<(MenuItem, Option<ConsoleCmd>, Vec<Option<ConsoleCmd>>)> = vec![
        (
            MenuItem::action(catalog.tr("Show Sidebar"))
                .with_shortcut("Alt+B")
                .with_checked(st.show_sidebar),
            Some(ConsoleCmd::ToggleSidebar),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Show Inspector"))
                .with_shortcut("Alt+I")
                .with_checked(st.show_inspector),
            Some(ConsoleCmd::ToggleInspector),
            Vec::new(),
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Jump to Live"))
                .with_shortcut("Alt+L")
                .with_enabled(st.can_jump_live),
            Some(ConsoleCmd::JumpToLive),
            Vec::new(),
        ),
    ];

    let stream_label = if st.streaming {
        catalog.tr("Pause Streaming")
    } else {
        catalog.tr("Resume Streaming")
    };
    let action_entries: Vec<(MenuItem, Option<ConsoleCmd>, Vec<Option<ConsoleCmd>>)> = vec![
        (
            MenuItem::action(stream_label)
                .with_shortcut("Alt+S")
                .with_enabled(st.can_stream),
            Some(ConsoleCmd::ToggleStreaming),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Insert Marker")).with_shortcut("Alt+M"),
            Some(ConsoleCmd::InsertMarker),
            Vec::new(),
        ),
        (
            MenuItem::action(catalog.tr("Reload Source")).with_shortcut("Alt+R"),
            Some(ConsoleCmd::ReloadSource),
            Vec::new(),
        ),
        (MenuItem::Separator, None, Vec::new()),
        (
            MenuItem::action(catalog.tr("Clear Buffer")).with_shortcut("Alt+K"),
            Some(ConsoleCmd::ClearBuffer),
            Vec::new(),
        ),
    ];

    let all = [
        (catalog.tr("File"), file_entries),
        (catalog.tr("Edit"), edit_entries),
        (catalog.tr("View"), view_entries),
        (catalog.tr("Action"), action_entries),
    ];

    let mut menus = Vec::with_capacity(all.len());
    let mut item_cmds = Vec::with_capacity(all.len());
    let mut sub_cmds = Vec::with_capacity(all.len());
    for (title, entries) in all {
        let mut items = Vec::with_capacity(entries.len());
        let mut cmds = Vec::with_capacity(entries.len());
        let mut subs = Vec::with_capacity(entries.len());
        for (item, cmd, sub) in entries {
            items.push(item);
            cmds.push(cmd);
            subs.push(sub);
        }
        menus.push(TopMenu::new(title, items));
        item_cmds.push(cmds);
        sub_cmds.push(subs);
    }

    ConsoleMenuSpec {
        menus,
        item_cmds,
        sub_cmds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn menu_spec_aligns_items_and_recent_submenus() {
        let cat = Catalog::default();
        let mut recent = RecentLogs::new();
        recent.record(PathBuf::from("/var/log/venus-microvm.log"));
        let st = ConsoleMenuState {
            has_selection: true,
            has_filtered: true,
            filter_active: true,
            show_sidebar: true,
            show_inspector: true,
            streaming: true,
            can_stream: true,
            can_jump_live: true,
            printing: false,
        };
        let spec = build_console_menus(&cat, &recent, &st);
        assert_eq!(spec.menus.len(), 4);
        assert_eq!(spec.menus[0].items.len(), spec.item_cmds[0].len());
        // File -> Open Recent submenu has [entry, separator, Clear Recent]
        assert_eq!(spec.sub_cmds[0][1].len(), 3);
        assert_eq!(spec.sub_cmds[0][1][0], Some(ConsoleCmd::OpenRecent(0)));
        assert_eq!(spec.sub_cmds[0][1][2], Some(ConsoleCmd::ClearRecent));
    }
}
