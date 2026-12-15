use crate::state::{ActiveSheet, DoubleClickAction, PreferenceTab, ThemeMode};
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, render_badge, render_button, render_checkbox, render_field_row,
    render_modal_overlay, render_toggle_switch,
};
use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use rusmit_core::{SkipRule, SkipRuleKind};
use rusmit_ssh::SshKeyType;
use rusmit_sync::{KdfAlgorithm, SyncVaultBackend};
use rusmit_vfs::ConflictMode;
use std::path::PathBuf;

pub fn render_preferences_window(
    view: &mut RootWindowView,
    palette: ThemePalette,
    window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let active_tab = view.state.preferences.active_tab;
    let view_ent_close = cx.entity();

    let tab_bar = div()
        .w_full()
        .pb(px(8.))
        .border_b_1()
        .border_color(palette.border_subtle)
        .flex()
        .flex_row()
        .flex_wrap()
        .gap(px(4.))
        .children(PreferenceTab::ALL.iter().enumerate().map(|(ix, &tab)| {
            let active = active_tab == tab;
            div()
                .id(("pref-tab", ix))
                .px(px(10.))
                .py(px(5.))
                .rounded(px(6.))
                .bg(if active {
                    palette.accent
                } else {
                    palette.surface_alt_bg
                })
                .border_1()
                .border_color(if active {
                    palette.accent
                } else {
                    palette.border_subtle
                })
                .text_xs()
                .font_weight(if active {
                    gpui::FontWeight::SEMIBOLD
                } else {
                    gpui::FontWeight::NORMAL
                })
                .text_color(if active {
                    palette.text_on_accent
                } else {
                    palette.text_primary
                })
                .cursor_pointer()
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.state.preferences.active_tab = tab;
                    cx.notify();
                }))
                .child(tab.title())
        }));

    let tab_content = match active_tab {
        PreferenceTab::General => render_general_tab(view, palette, window, cx),
        PreferenceTab::Files => render_files_tab(view, palette, window, cx),
        PreferenceTab::Keys => render_keys_tab(view, palette, window, cx),
        PreferenceTab::Transfers => render_transfers_tab(view, palette, window, cx),
        PreferenceTab::Cloud => render_cloud_tab(view, palette, window, cx),
        PreferenceTab::Rules => render_rules_tab(view, palette, window, cx),
        PreferenceTab::Advanced => render_advanced_tab(view, palette, window, cx),
        PreferenceTab::SyncVault => render_sync_vault_tab(view, palette, window, cx),
    };

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(12.))
        .child(tab_bar)
        .child(tab_content);

    let footer = render_button(
        "pref-done",
        "Done",
        ButtonVariant::Primary,
        false,
        palette,
        move |window, cx| {
            view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
        },
    );

    render_modal_overlay(
        "preferences-modal",
        "Settings",
        720.0,
        640.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

fn render_general_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .w(px(145.))
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child("Appearance"),
                )
                .children(
                    [
                        (ThemeMode::System, "System"),
                        (ThemeMode::Light, "Light"),
                        (ThemeMode::Dark, "Dark"),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(ix, (m, lbl))| {
                        let active = prefs.theme == m;
                        div()
                            .id(("pref-theme", ix))
                            .px(px(9.))
                            .py(px(4.))
                            .rounded(px(5.))
                            .bg(if active {
                                palette.accent
                            } else {
                                palette.badge_bg
                            })
                            .text_xs()
                            .text_color(if active {
                                palette.text_on_accent
                            } else {
                                palette.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.state.preferences.theme = m;
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .child(render_field_row(
            "Default Local Folder",
            palette,
            view.inputs.pref_default_local.clone(),
        ))
        .child(render_toggle_switch(
            "pref-new-tab-conn",
            "Open new tab when connecting from Favorites",
            prefs.open_new_tab_on_connect,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.open_new_tab_on_connect;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_toggle_switch(
            "pref-show-places",
            "Show Places sidebar in new windows",
            prefs.show_places_bar,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.show_places_bar;
                        *b = !*b;
                        v.state.active_window_mut().dual_pane.places.collapsed = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_toggle_switch(
            "pref-confirm-quit",
            "Confirm before quitting with active transfers",
            prefs.confirm_quit_with_active_transfers,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.confirm_quit_with_active_transfers;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        // FontChooserView.nib parity: Editor Font Picker Section
        .child(
            div()
                .p(px(10.))
                .rounded(px(6.))
                .bg(palette.surface_alt_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_secondary)
                        .child("EDITOR MONOSPACE FONT"),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div().flex().gap(px(5.)).children(
                                ["SF Mono", "Menlo", "JetBrains Mono", "Courier New"]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(ix, fam)| {
                                        let active = prefs.editor_font.family == fam;
                                        div()
                                            .id(("font-fam", ix))
                                            .px(px(8.))
                                            .py(px(4.))
                                            .rounded(px(5.))
                                            .bg(if active {
                                                palette.accent
                                            } else {
                                                palette.badge_bg
                                            })
                                            .text_xs()
                                            .text_color(if active {
                                                palette.text_on_accent
                                            } else {
                                                palette.text_primary
                                            })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |v, _, _, cx| {
                                                v.state.preferences.editor_font.family =
                                                    fam.to_string();
                                                cx.notify();
                                            }))
                                            .child(fam)
                                    }),
                            ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_primary)
                                        .child(format!("{} pt", prefs.editor_font.size_pt)),
                                )
                                .child(render_button(
                                    "font-dec",
                                    "-",
                                    ButtonVariant::Secondary,
                                    prefs.editor_font.size_pt <= 10,
                                    palette,
                                    {
                                        let view_ent = cx.entity();
                                        move |_, cx| {
                                            view_ent.update(cx, |v, cx| {
                                                let sz =
                                                    &mut v.state.preferences.editor_font.size_pt;
                                                *sz = sz.saturating_sub(1).max(10);
                                                let px_sz = *sz as f32;
                                                v.inputs.remote_editor.update(cx, |ce, cx| {
                                                    ce.font_size_px = px_sz;
                                                    cx.notify();
                                                });
                                                cx.notify();
                                            });
                                        }
                                    },
                                ))
                                .child(render_button(
                                    "font-inc",
                                    "+",
                                    ButtonVariant::Secondary,
                                    prefs.editor_font.size_pt >= 22,
                                    palette,
                                    {
                                        let view_ent = cx.entity();
                                        move |_, cx| {
                                            view_ent.update(cx, |v, cx| {
                                                let sz =
                                                    &mut v.state.preferences.editor_font.size_pt;
                                                *sz = (*sz + 1).min(22);
                                                let px_sz = *sz as f32;
                                                v.inputs.remote_editor.update(cx, |ce, cx| {
                                                    ce.font_size_px = px_sz;
                                                    cx.notify();
                                                });
                                                cx.notify();
                                            });
                                        }
                                    },
                                )),
                        ),
                ),
        )
        .into_any_element()
}

fn render_files_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_add_ed = cx.entity();

    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .w(px(145.))
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child("Double-Click Action"),
                )
                .children(
                    [
                        (DoubleClickAction::Transfer, "Transfer"),
                        (DoubleClickAction::Edit, "Edit in Remote Editor"),
                        (DoubleClickAction::QuickLook, "Quick Look"),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(ix, (act, lbl))| {
                        let active = prefs.double_click_action == act;
                        div()
                            .id(("pref-dbl", ix))
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(5.))
                            .bg(if active {
                                palette.accent
                            } else {
                                palette.badge_bg
                            })
                            .text_xs()
                            .text_color(if active {
                                palette.text_on_accent
                            } else {
                                palette.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.state.preferences.double_click_action = act;
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .child(render_toggle_switch(
            "pref-hidden-def",
            "Show invisible (dot) files by default",
            prefs.show_hidden_files_default,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.show_hidden_files_default;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_toggle_switch(
            "pref-modtime",
            "Preserve file modification timestamps on transfer",
            prefs.preserve_modtime,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.preserve_modtime;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(
            div()
                .p(px(10.))
                .rounded(px(6.))
                .bg(palette.surface_alt_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_secondary)
                                .child("CUSTOM FILE EDITORS"),
                        )
                        .child(render_button(
                            "pref-add-editor",
                            "+ Add .toml -> Built-in",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_add_ed.update(cx, |v, cx| {
                                    v.state
                                        .preferences
                                        .custom_editors
                                        .insert("toml".to_string(), "Built-in Editor".to_string());
                                    cx.notify();
                                });
                            },
                        )),
                )
                .children(
                    prefs
                        .custom_editors
                        .into_iter()
                        .enumerate()
                        .map(|(ix, (ext, app))| {
                            let ext_rm = ext.clone();
                            div()
                                .id(("pref-ed-row", ix))
                                .px(px(6.))
                                .py(px(3.))
                                .rounded(px(4.))
                                .bg(palette.surface_bg)
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_xs()
                                .child(format!(".{ext} → {app}"))
                                .child(
                                    div()
                                        .id(("pref-ed-rm", ix))
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |v, _, _, cx| {
                                            v.state.preferences.custom_editors.remove(&ext_rm);
                                            cx.notify();
                                        }))
                                        .child("Remove"),
                                )
                        }),
                ),
        )
        .into_any_element()
}

fn render_keys_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let selected_key = prefs
        .selected_key_index
        .and_then(|i| prefs.ssh_keys.get(i).cloned());
    let view_ent_scan = cx.entity();
    let view_ent_gen = cx.entity();

    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_secondary)
                        .child(format!("SSH KEYS ({})", prefs.ssh_keys.len())),
                )
                .child(render_button(
                    "keys-scan-btn",
                    "Reload Keys",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_scan.update(cx, |v, cx| {
                            v.reload_ssh_keys_from_safe_dir();
                            cx.notify();
                        });
                    },
                )),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(10.))
                .child(
                    div()
                        .id("keys-list-scroll")
                        .flex_1()
                        .min_w_0()
                        .max_h(px(160.))
                        .overflow_y_scroll()
                        .p(px(6.))
                        .rounded(px(6.))
                        .bg(palette.surface_bg)
                        .border_1()
                        .border_color(palette.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .when(prefs.ssh_keys.is_empty(), |d| {
                            d.child(
                                div()
                                    .p(px(10.))
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("No SSH keys found in workspace SSH directory."),
                            )
                        })
                        .children(prefs.ssh_keys.iter().enumerate().map(|(ix, key)| {
                            let active = prefs.selected_key_index == Some(ix);
                            div()
                                .id(("ssh-key-row", ix))
                                .px(px(8.))
                                .py(px(5.))
                                .rounded(px(4.))
                                .bg(if active {
                                    palette.selection_bg
                                } else {
                                    palette.surface_alt_bg
                                })
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.))
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state.preferences.selected_key_index = Some(ix);
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .overflow_hidden()
                                        .child(render_icon(IconKind::Key, 13.0, palette.accent))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_xs()
                                                .text_color(palette.text_primary)
                                                .truncate()
                                                .child(key.label.clone()),
                                        ),
                                )
                                .child(render_badge(
                                    format!("{:?}", key.key_type),
                                    palette.badge_bg,
                                    palette.text_secondary,
                                ))
                        })),
                )
                // KeyDetailsView.nib parity
                .child(
                    div()
                        .w(px(260.))
                        .p(px(8.))
                        .rounded(px(6.))
                        .bg(palette.surface_alt_bg)
                        .border_1()
                        .border_color(palette.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_secondary)
                                .child("KEY DETAILS"),
                        )
                        .when_none(&selected_key, |d| {
                            d.child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("Select a key to inspect its SHA-256 fingerprint."),
                            )
                        })
                        .when_some(selected_key, |d, k| {
                            d.child(
                                div()
                                    .text_xs()
                                    .text_color(palette.text_primary)
                                    .child(format!("Name: {}", k.label)),
                            )
                            .child(div().text_xs().text_color(palette.text_secondary).child(
                                format!("Type: {:?} (Encrypted: {})", k.key_type, k.encrypted),
                            ))
                            .child(
                                div()
                                    .w_full()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .truncate()
                                    .child(k.fingerprint_sha256),
                            )
                        }),
                ),
        )
        // KeyGenerationView.nib parity
        .child(
            div()
                .p(px(10.))
                .rounded(px(6.))
                .bg(palette.surface_alt_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_secondary)
                                .child("GENERATE NEW SSH KEY"),
                        )
                        .child(
                            div().flex().gap(px(4.)).children(
                                [
                                    (SshKeyType::Ed25519, "Ed25519"),
                                    (SshKeyType::Ecdsa, "ECDSA"),
                                    (SshKeyType::Rsa, "RSA 4096"),
                                ]
                                .into_iter()
                                .enumerate()
                                .map(|(ix, (kt, lbl))| {
                                    let active = prefs.key_gen_draft.key_type == kt;
                                    div()
                                        .id(("keygen-type", ix))
                                        .px(px(7.))
                                        .py(px(3.))
                                        .rounded(px(4.))
                                        .bg(if active {
                                            palette.accent
                                        } else {
                                            palette.badge_bg
                                        })
                                        .text_xs()
                                        .text_color(if active {
                                            palette.text_on_accent
                                        } else {
                                            palette.text_primary
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |v, _, _, cx| {
                                            v.state.preferences.key_gen_draft.key_type = kt;
                                            cx.notify();
                                        }))
                                        .child(lbl)
                                }),
                            ),
                        ),
                )
                .child(render_field_row(
                    "Key Filename",
                    palette,
                    view.inputs.keygen_filename.clone(),
                ))
                .child(render_field_row(
                    "Comment",
                    palette,
                    view.inputs.keygen_comment.clone(),
                ))
                .child(render_field_row(
                    "Passphrase (optional)",
                    palette,
                    view.inputs.keygen_passphrase.clone(),
                ))
                .child(div().flex().justify_end().child(render_button(
                    "keygen-submit",
                    "Generate SSH Key Pair",
                    ButtonVariant::Primary,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_gen.update(cx, |v, cx| {
                            v.generate_ssh_key_from_prefs(cx);
                        });
                    },
                ))),
        )
        .into_any_element()
}

fn render_transfers_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_apply = cx.entity();

    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format!(
                            "Max Concurrent Transfers: {}",
                            prefs.max_concurrent_transfers
                        )),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(4.))
                        .child(render_button(
                            "tr-conc-dec",
                            "-",
                            ButtonVariant::Secondary,
                            prefs.max_concurrent_transfers <= 1,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let c = &mut v.state.preferences.max_concurrent_transfers;
                                        *c = c.saturating_sub(1).max(1);
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "tr-conc-inc",
                            "+",
                            ButtonVariant::Secondary,
                            prefs.max_concurrent_transfers >= 16,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let c = &mut v.state.preferences.max_concurrent_transfers;
                                        *c = (*c + 1).min(16);
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .w(px(145.))
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child("Default Conflict Mode"),
                )
                .children(
                    [
                        (ConflictMode::Ask, "Ask"),
                        (ConflictMode::Overwrite, "Replace"),
                        (ConflictMode::Resume, "Resume"),
                        (ConflictMode::KeepBoth, "Keep Both"),
                        (ConflictMode::Skip, "Skip"),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(ix, (m, lbl))| {
                        let active = prefs.default_conflict_mode == m;
                        div()
                            .id(("pref-conf", ix))
                            .px(px(7.))
                            .py(px(3.))
                            .rounded(px(4.))
                            .bg(if active {
                                palette.accent
                            } else {
                                palette.badge_bg
                            })
                            .text_xs()
                            .text_color(if active {
                                palette.text_on_accent
                            } else {
                                palette.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.state.preferences.default_conflict_mode = m;
                                v.sync_preferences_to_engine();
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .child(render_toggle_switch(
            "pref-fxp",
            "Prefer server-to-server FXP transfers when supported",
            prefs.prefer_fxp,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.prefer_fxp;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_toggle_switch(
            "pref-throttle",
            "Enable Bandwidth Throttling",
            prefs.throttle_enabled,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.throttle_enabled;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_field_row(
            "Upload Limit (KB/s)",
            palette,
            view.inputs.pref_upload_kbps.clone(),
        ))
        .child(render_field_row(
            "Download Limit (KB/s)",
            palette,
            view.inputs.pref_download_kbps.clone(),
        ))
        .child(div().flex().justify_end().child(render_button(
            "pref-apply-throttle",
            "Apply Queue & Throttle Settings",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_apply.update(cx, |v, cx| v.apply_transfer_preferences(window, cx));
            },
        )))
        .into_any_element()
}

fn render_cloud_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_add = cx.entity();
    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(render_field_row(
            "Default S3 Region",
            palette,
            view.inputs.pref_s3_region.clone(),
        ))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .w(px(145.))
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child("S3 Storage Class"),
                )
                .children(
                    ["STANDARD", "STANDARD_IA", "GLACIER_IR"]
                        .into_iter()
                        .enumerate()
                        .map(|(ix, sc)| {
                            let active = prefs.s3_storage_class == sc;
                            div()
                                .id(("pref-s3-sc", ix))
                                .px(px(8.))
                                .py(px(4.))
                                .rounded(px(5.))
                                .bg(if active {
                                    palette.accent
                                } else {
                                    palette.badge_bg
                                })
                                .text_xs()
                                .text_color(if active {
                                    palette.text_on_accent
                                } else {
                                    palette.text_primary
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state.preferences.s3_storage_class = sc.to_string();
                                    cx.notify();
                                }))
                                .child(sc)
                        }),
                ),
        )
        .child(
            div()
                .p(px(10.))
                .rounded(px(6.))
                .bg(palette.surface_alt_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_secondary)
                                .child("DEFAULT UPLOAD HEADERS"),
                        )
                        .child(render_button(
                            "pref-add-s3-hdr",
                            "+ Add Cache-Control",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_add.update(cx, |v, cx| {
                                    v.state.preferences.s3_custom_headers.push((
                                        "Cache-Control".to_string(),
                                        "public, max-age=86400".to_string(),
                                    ));
                                    cx.notify();
                                });
                            },
                        )),
                )
                .children(
                    prefs
                        .s3_custom_headers
                        .into_iter()
                        .enumerate()
                        .map(|(ix, (k, val))| {
                            div()
                                .id(("pref-cloud-hdr", ix))
                                .px(px(6.))
                                .py(px(3.))
                                .rounded(px(4.))
                                .bg(palette.surface_bg)
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_xs()
                                .child(format!("{k}: {val}"))
                                .child(
                                    div()
                                        .id(("pref-cloud-rm", ix))
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |v, _, _, cx| {
                                            v.state.preferences.s3_custom_headers.remove(ix);
                                            cx.notify();
                                        }))
                                        .child("Remove"),
                                )
                        }),
                ),
        )
        .into_any_element()
}

fn render_rules_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_add = cx.entity();

    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(render_toggle_switch(
            "pref-rules-enabled",
            "Enable Skip Rules during Transfers & Sync",
            prefs.rules_enabled,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.rules_enabled;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .child(view.inputs.pref_rule_pattern.clone()),
                )
                .child(render_button(
                    "pref-add-rule",
                    "+ Add Glob Rule",
                    ButtonVariant::Primary,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_add.update(cx, |v, cx| {
                            let pat = v
                                .inputs
                                .pref_rule_pattern
                                .read(cx)
                                .text()
                                .trim()
                                .to_string();
                            if !pat.is_empty() {
                                v.state.preferences.skip_rules.push(SkipRule {
                                    name: format!("Skip {pat}"),
                                    enabled: true,
                                    rule: SkipRuleKind::Glob { pattern: pat },
                                });
                                v.inputs
                                    .pref_rule_pattern
                                    .update(cx, |inp, cx| inp.set_text("", cx));
                                cx.notify();
                            }
                        });
                    },
                )),
        )
        .child(div().flex().flex_col().gap(px(4.)).children(
            prefs.skip_rules.into_iter().enumerate().map(|(ix, rule)| {
                div()
                    .id(("pref-rule-row", ix))
                    .px(px(8.))
                    .py(px(5.))
                    .rounded(px(5.))
                    .bg(palette.surface_alt_bg)
                    .border_1()
                    .border_color(palette.border_subtle)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(render_checkbox(
                        ("pref-rule-chk", ix),
                        rule.name,
                        rule.enabled,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |_, cx| {
                                view_ent.update(cx, |v, cx| {
                                    if let Some(r) = v.state.preferences.skip_rules.get_mut(ix) {
                                        r.enabled = !r.enabled;
                                        cx.notify();
                                    }
                                });
                            }
                        },
                    ))
                    .child(
                        div()
                            .id(("pref-rule-del", ix))
                            .text_xs()
                            .text_color(palette.danger)
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, _, cx| {
                                v.state.preferences.skip_rules.remove(ix);
                                cx.notify();
                            }))
                            .child("Delete"),
                    )
            }),
        ))
        .into_any_element()
}

fn render_advanced_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_apply = cx.entity();
    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(render_field_row(
            "Keep-Alive Interval (s)",
            palette,
            view.inputs.pref_keep_alive_secs.clone(),
        ))
        .child(render_field_row(
            "Connect Timeout (s)",
            palette,
            view.inputs.pref_connect_timeout_secs.clone(),
        ))
        .child(render_field_row(
            "I/O Timeout (s)",
            palette,
            view.inputs.pref_io_timeout_secs.clone(),
        ))
        .child(render_field_row(
            "Transcript Ring Capacity",
            palette,
            view.inputs.pref_transcript_max_entries.clone(),
        ))
        .child(render_toggle_switch(
            "pref-proxy-enabled",
            "Enable HTTP/SOCKS Proxy",
            prefs.proxy_enabled,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.preferences.proxy_enabled;
                        *b = !*b;
                        v.sync_preferences_to_engine();
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_field_row(
            "Proxy Host",
            palette,
            view.inputs.pref_proxy_host.clone(),
        ))
        .child(render_field_row(
            "Proxy Port",
            palette,
            view.inputs.pref_proxy_port.clone(),
        ))
        .child(render_field_row(
            "Proxy Username",
            palette,
            view.inputs.pref_proxy_username.clone(),
        ))
        .child(render_field_row(
            "Proxy Password",
            palette,
            view.inputs.pref_proxy_password.clone(),
        ))
        .child(div().flex().justify_end().child(render_button(
            "pref-apply-adv",
            "Apply Advanced & Proxy Settings",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_apply.update(cx, |v, cx| {
                    v.apply_transfer_preferences(window, cx);
                });
            },
        )))
        .into_any_element()
}

fn render_sync_vault_tab(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prefs = view.state.preferences.clone();
    let view_ent_sync = cx.entity();
    let view_ent_reset_open = cx.entity();
    let view_ent_reset_cancel = cx.entity();
    let view_ent_reset_confirm = cx.entity();

    let backend_kind = match &prefs.vault_backend {
        SyncVaultBackend::LocalVault { .. } => 0,
        SyncVaultBackend::UserFolder { .. } => 1,
        SyncVaultBackend::GitRepository { .. } => 2,
        SyncVaultBackend::S3Bucket { .. } => 3,
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .text_xs()
                .text_color(palette.text_secondary)
                .child("User-owned AES-GCM encrypted Favorites & Settings Vault (Clean-Room: zero third-party cloud accounts)."),
        )
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(6.))
                .children(
                    [
                        (0usize, "Local Vault"),
                        (1usize, "User Folder"),
                        (2usize, "Git Repository"),
                        (3usize, "S3 Bucket"),
                    ]
                    .into_iter()
                    .map(|(ix, lbl)| {
                        let active = backend_kind == ix;
                        div()
                            .id(("vault-bk", ix))
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(5.))
                            .bg(if active {
                                palette.accent
                            } else {
                                palette.badge_bg
                            })
                            .text_xs()
                            .text_color(if active {
                                palette.text_on_accent
                            } else {
                                palette.text_primary
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, window, cx| {
                                let target = v.inputs.pref_vault_target.read(cx).text().to_string();
                                let s3_bkt = v.inputs.pref_vault_s3_bucket.read(cx).text().to_string();
                                let s3_ep = v.inputs.pref_vault_s3_endpoint.read(cx).text().to_string();
                                v.state.preferences.vault_backend = match ix {
                                    1 => SyncVaultBackend::UserFolder { path: target },
                                    2 => SyncVaultBackend::GitRepository { remote_url: target },
                                    3 => SyncVaultBackend::S3Bucket {
                                        bucket: if s3_bkt.trim().is_empty() { target } else { s3_bkt },
                                        endpoint: s3_ep,
                                    },
                                    _ => SyncVaultBackend::LocalVault { path: target },
                                };
                                v.sync_inputs_from_state(window, cx);
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .when(backend_kind != 3, |col| {
            col.child(render_field_row(
                "Vault Path / Folder / URL",
                palette,
                view.inputs.pref_vault_target.clone(),
            ))
        })
        .when(backend_kind == 3, |col| {
            col.child(render_field_row(
                "S3 Vault Endpoint",
                palette,
                view.inputs.pref_vault_s3_endpoint.clone(),
            ))
            .child(render_field_row(
                "S3 Vault Bucket",
                palette,
                view.inputs.pref_vault_s3_bucket.clone(),
            ))
            .child(render_field_row(
                "S3 Vault Region",
                palette,
                view.inputs.pref_vault_s3_region.clone(),
            ))
            .child(render_field_row(
                "S3 Access Key",
                palette,
                view.inputs.pref_vault_s3_access_key.clone(),
            ))
            .child(render_field_row(
                "S3 Secret Key",
                palette,
                view.inputs.pref_vault_s3_secret_key.clone(),
            ))
        })
        .child(render_field_row(
            "Vault Passphrase",
            palette,
            view.inputs.pref_vault_passphrase.clone(),
        ))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format!(
                            "KDF: {:?} • Revision: {}",
                            match prefs.kdf {
                                KdfAlgorithm::Argon2id { .. } => "Argon2id",
                                KdfAlgorithm::Pbkdf2Sha256 { .. } => "PBKDF2-SHA256",
                            },
                            prefs.vault_revision
                        )),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .child(render_button(
                            "vault-reset-btn",
                            "Reset Vault…",
                            ButtonVariant::Danger,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_reset_open.update(cx, |v, cx| {
                                    v.state.preferences.sync_reset_confirm_open = true;
                                    cx.notify();
                                });
                            },
                        ))
                        .child(render_button(
                            "vault-sync-btn",
                            "Sync Vault Now",
                            ButtonVariant::Primary,
                            false,
                            palette,
                            move |window, cx| {
                                view_ent_sync.update(cx, |v, cx| v.run_vault_sync(window, cx));
                            },
                        )),
                ),
        )
        .when(prefs.sync_reset_confirm_open, |col| {
            col.child(
                div()
                    .p(px(10.))
                    .rounded(px(6.))
                    .bg(palette.danger_soft)
                    .border_1()
                    .border_color(palette.danger.opacity(0.4))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.danger)
                            .child("Reset local vault revision and clear vault passphrase?"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.))
                            .child(render_button(
                                "vault-reset-cancel",
                                "Cancel",
                                ButtonVariant::Secondary,
                                false,
                                palette,
                                move |_, cx| {
                                    view_ent_reset_cancel.update(cx, |v, cx| {
                                        v.state.preferences.sync_reset_confirm_open = false;
                                        cx.notify();
                                    });
                                },
                            ))
                            .child(render_button(
                                "vault-reset-ok",
                                "Confirm Reset",
                                ButtonVariant::Danger,
                                false,
                                palette,
                                move |_, cx| {
                                    view_ent_reset_confirm.update(cx, |v, cx| {
                                        v.state.preferences.vault_revision = 0;
                                        v.state.preferences.vault_passphrase = None;
                                        v.state.preferences.sync_reset_confirm_open = false;
                                        v.state.preferences.last_vault_error = None;
                                        v.inputs.pref_vault_passphrase.update(cx, |inp, cx| {
                                            inp.set_text("", cx);
                                        });
                                        v.set_status("Sync vault reset", false);
                                        cx.notify();
                                    });
                                },
                            )),
                    ),
            )
        })
        .when_some(prefs.last_vault_error, |col, err| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.danger_soft)
                    .text_xs()
                    .text_color(palette.danger)
                    .child(err),
            )
        })
        .into_any_element()
}

pub fn render_welcome_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.first_launch.clone();
    let (heading, desc) = match model.step {
        0 => (
            "Welcome to Rusmit",
            "A 100% Rust, Clean-Room dual-pane file transfer client built on GPUI.",
        ),
        1 => (
            "18 Protocols & Encrypted Favorites",
            "Connect over SFTP, FTP/FTPS, S3, Backblaze B2, Azure, OpenStack Swift, WebDAV, and Cloud Storage.",
        ),
        _ => (
            "Folder Sync, Remote Editor & Activity Queue",
            "Compare and synchronize directories, edit remote text files with line numbers, and monitor queued transfers.",
        ),
    };

    let view_ent_prev = cx.entity();
    let view_ent_next = cx.entity();
    let view_ent_done = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(12.))
        .py(px(12.))
        .child(render_icon(IconKind::Server, 52.0, palette.accent))
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child(heading),
        )
        .child(
            div()
                .max_w(px(400.))
                .text_center()
                .text_xs()
                .text_color(palette.text_secondary)
                .child(desc),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_muted)
                .child(format!("Step {} of {}", model.step + 1, model.total_steps)),
        )
        .child(render_checkbox(
            "welcome-startup",
            "Show this tour on startup",
            model.show_on_startup,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let b = &mut v.state.first_launch.show_on_startup;
                        *b = !*b;
                        cx.notify();
                    });
                }
            },
        ));

    let footer = div()
        .flex()
        .gap(px(8.))
        .when(model.step > 0, |d| {
            d.child(render_button(
                "welcome-prev",
                "Previous",
                ButtonVariant::Secondary,
                false,
                palette,
                move |_, cx| {
                    view_ent_prev.update(cx, |v, cx| {
                        v.state.first_launch.step = v.state.first_launch.step.saturating_sub(1);
                        cx.notify();
                    });
                },
            ))
        })
        .when(model.step + 1 < model.total_steps, |d| {
            d.child(render_button(
                "welcome-next",
                "Next",
                ButtonVariant::Primary,
                false,
                palette,
                move |_, cx| {
                    view_ent_next.update(cx, |v, cx| {
                        v.state.first_launch.step += 1;
                        cx.notify();
                    });
                },
            ))
        })
        .when(model.step + 1 >= model.total_steps, |d| {
            d.child(render_button(
                "welcome-done",
                "Get Started",
                ButtonVariant::Primary,
                false,
                palette,
                move |window, cx| {
                    view_ent_done.update(cx, |v, cx| v.close_active_sheet(window, cx));
                },
            ))
        });

    render_modal_overlay(
        "welcome-modal",
        "Welcome to Rusmit",
        500.0,
        380.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_about_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let about = view.state.about.clone();
    let view_ent_ack = cx.entity();
    let view_ent_close = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(10.))
        .py(px(10.))
        .child(render_icon(IconKind::Server, 56.0, palette.accent))
        .child(
            div()
                .text_base()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(palette.text_primary)
                .child(about.app_name),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_secondary)
                .child(format!("Version {} (Build {})", about.version, about.build)),
        )
        .child(
            div()
                .text_center()
                .text_xs()
                .text_color(palette.text_muted)
                .child("Clean-Room 100% Rust Dual-Pane File Transfer Client built with GPUI."),
        );

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "about-ack",
            "Acknowledgments…",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_ack.update(cx, |v, cx| {
                    v.open_sheet(ActiveSheet::Acknowledgments, window, cx);
                });
            },
        ))
        .child(render_button(
            "about-close",
            "Close",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ));

    render_modal_overlay(
        "about-modal",
        "About Rusmit",
        420.0,
        320.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_acknowledgments_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let entries = view.state.about.acknowledgments.clone();
    let view_ent_close = cx.entity();

    let body =
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(8.))
            .children(entries.into_iter().enumerate().map(|(ix, entry)| {
                div()
                    .id(("ack-row", ix))
                    .p(px(10.))
                    .rounded(px(6.))
                    .bg(palette.surface_alt_bg)
                    .border_1()
                    .border_color(palette.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(palette.text_primary)
                                    .child(entry.component),
                            )
                            .child(render_badge(
                                entry.license,
                                palette.badge_bg,
                                palette.text_secondary,
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.text_secondary)
                            .child(entry.notice),
                    )
            }));

    let footer = render_button(
        "ack-close",
        "Done",
        ButtonVariant::Primary,
        false,
        palette,
        move |window, cx| {
            view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
        },
    );

    render_modal_overlay(
        "acknowledgments-modal",
        "Acknowledgments",
        500.0,
        420.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub(crate) fn resolve_safe_ssh_dir(
    state_isolated: bool,
    engine_isolated: bool,
    storage_root: &std::path::Path,
    custom_ssh_path: Option<&str>,
) -> PathBuf {
    if state_isolated || engine_isolated {
        storage_root.join("ssh")
    } else if let Some(custom) = custom_ssh_path {
        PathBuf::from(custom)
    } else {
        storage_root.join("ssh")
    }
}

impl RootWindowView {
    pub fn safe_ssh_dir(&self) -> PathBuf {
        resolve_safe_ssh_dir(
            self.state.isolated_mode,
            self.engine.is_isolated(),
            &self.engine.config().storage_root,
            self.state.preferences.ssh_config_path.as_deref(),
        )
    }

    pub fn reload_ssh_keys_from_safe_dir(&mut self) {
        let dir = self.safe_ssh_dir();
        if let Ok(keys) = self.engine.list_ssh_keys_in_dir(&dir) {
            self.state.preferences.ssh_keys = keys;
        }
    }

    pub fn generate_ssh_key_from_prefs(&mut self, cx: &mut Context<Self>) {
        let dir = self.safe_ssh_dir();
        let draft = self.state.preferences.key_gen_draft.clone();
        match self.engine.generate_ssh_key(&draft, &dir) {
            Ok(entry) => {
                self.state.preferences.ssh_keys.push(entry);
                self.state.preferences.selected_key_index =
                    Some(self.state.preferences.ssh_keys.len() - 1);
                self.set_status("Generated SSH key pair", false);
            }
            Err(e) => {
                self.set_status(format!("Key generation failed: {e}"), true);
            }
        }
        cx.notify();
    }

    pub fn apply_transfer_preferences(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prefs = self.state.preferences.clone();
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move { bridge.apply_preferences_to_engine(&prefs).await },
            |this, res, _, _| match res {
                Ok(()) => this.set_status("Applied preferences to engine", false),
                Err(e) => this.set_status(format!("Invalid preferences: {e}"), true),
            },
        );
    }

    pub fn run_vault_sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prefs = self.state.preferences.clone();
        let cancel = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .new_child_cancel();
        let payload = serde_json::to_vec(&self.state.servers_view.favorites).unwrap_or_default();
        let bridge = self.engine.clone();
        self.state.preferences.last_vault_error = None;

        self.spawn_engine(
            window,
            cx,
            async move { bridge.sync_vault(&prefs, payload, &cancel).await },
            |this, res, _, _| match res {
                Ok(Some(cursor)) => {
                    this.state.preferences.vault_revision = cursor.revision;
                    this.state.preferences.last_vault_error = None;
                    this.set_status(
                        format!("Vault synced (revision {})", cursor.revision),
                        false,
                    );
                }
                Ok(None) => {
                    this.set_status("Vault synced", false);
                }
                Err(e) => {
                    this.state.preferences.last_vault_error = Some(e.to_string());
                }
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn safe_ssh_dir_enforces_isolated_sandbox_over_custom_path() {
        let storage = Path::new("/tmp/rusmit_isolated_storage");
        let custom = Some("/Users/developer/.ssh");

        assert_eq!(
            resolve_safe_ssh_dir(true, false, storage, custom),
            PathBuf::from("/tmp/rusmit_isolated_storage/ssh")
        );
        assert_eq!(
            resolve_safe_ssh_dir(false, true, storage, custom),
            PathBuf::from("/tmp/rusmit_isolated_storage/ssh")
        );
        assert_eq!(
            resolve_safe_ssh_dir(true, true, storage, custom),
            PathBuf::from("/tmp/rusmit_isolated_storage/ssh")
        );
        assert_eq!(
            resolve_safe_ssh_dir(false, false, storage, custom),
            PathBuf::from("/Users/developer/.ssh")
        );
        assert_eq!(
            resolve_safe_ssh_dir(false, false, storage, None),
            PathBuf::from("/tmp/rusmit_isolated_storage/ssh")
        );
    }
}
