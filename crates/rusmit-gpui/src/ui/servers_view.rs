use crate::state::{ActiveSheet, ProtocolKindDraft};
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, render_badge, render_button, render_field_row, render_modal_overlay,
};
use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use rusmit_favorites::{FavoriteGroup, FavoriteRecord};
use rusmit_protocols::ProtocolKind;
use uuid::Uuid;

pub fn render_servers_view_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.servers_view.clone();
    let filtered = model
        .filtered_favorites()
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let groups = model.groups.clone();
    let bonjour = model.bonjour.clone();

    let view_ent_close = cx.entity();
    let view_ent_add = cx.entity();
    let view_ent_qc = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(12.))
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .child(view.inputs.servers_search.clone()),
                )
                .child(render_button(
                    "srv-quick-connect",
                    "Quick Connect…",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent_qc.update(cx, |v, cx| {
                            v.open_sheet(ActiveSheet::Connect, window, cx);
                        });
                    },
                ))
                .child(render_button(
                    "srv-new-fav",
                    "New Favorite…",
                    ButtonVariant::Primary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent_add.update(cx, |v, cx| {
                            v.state.favorites_editor.discard_draft();
                            v.state.favorites_editor.selected_id = None;
                            v.open_sheet(ActiveSheet::FavoritesEditor, window, cx);
                        });
                    },
                )),
        )
        // Protocol family filter chips
        .child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(6.))
                .child({
                    let active = model.selected_family.is_none();
                    div()
                        .id("srv-fam-all")
                        .px(px(8.))
                        .py(px(3.))
                        .rounded(px(12.))
                        .bg(if active {
                            palette.accent
                        } else {
                            palette.badge_bg
                        })
                        .text_xs()
                        .text_color(if active {
                            palette.text_on_accent
                        } else {
                            palette.text_secondary
                        })
                        .cursor_pointer()
                        .on_click(cx.listener(|v, _, _, cx| {
                            v.state.servers_view.selected_family = None;
                            cx.notify();
                        }))
                        .child("All Protocols")
                })
                .children(
                    ProtocolKind::ALL_FAMILIES
                        .iter()
                        .enumerate()
                        .map(|(ix, &fam)| {
                            let active = model.selected_family == Some(fam);
                            div()
                                .id(("srv-fam", ix))
                                .px(px(8.))
                                .py(px(3.))
                                .rounded(px(12.))
                                .bg(if active {
                                    palette.accent
                                } else {
                                    palette.badge_bg
                                })
                                .text_xs()
                                .text_color(if active {
                                    palette.text_on_accent
                                } else {
                                    palette.text_secondary
                                })
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state.servers_view.selected_family = Some(fam);
                                    cx.notify();
                                }))
                                .child(fam.display_name())
                        }),
                ),
        )
        // Favorites List + Groups summary
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(10.))
                .min_h(px(260.))
                .child(
                    // Groups column
                    div()
                        .w(px(150.))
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
                                .text_color(palette.text_muted)
                                .child("GROUPS"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .child(format!("All ({})", model.favorites.len())),
                        )
                        .children(groups.into_iter().map(|g| {
                            div()
                                .text_xs()
                                .text_color(palette.text_secondary)
                                .truncate()
                                .child(g.name)
                        }))
                        .when(!bonjour.is_empty(), |col| {
                            col.child(
                                div()
                                    .mt(px(8.))
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(palette.text_muted)
                                    .child(format!("BONJOUR ({})", bonjour.len())),
                            )
                        }),
                )
                .child(
                    // Favorites grid/list
                    div()
                        .flex_1()
                        .min_w_0()
                        .p(px(8.))
                        .rounded(px(6.))
                        .bg(palette.surface_bg)
                        .border_1()
                        .border_color(palette.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .when(filtered.is_empty(), |d| {
                            d.child(
                                div()
                                    .p(px(16.))
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child(
                                        "No matching favorites. Create one with 'New Favorite…'.",
                                    ),
                            )
                        })
                        .children(filtered.into_iter().enumerate().map(|(ix, fav)| {
                            let fav_conn = fav.clone();
                            let fav_edit = fav.id;
                            let fav_del = fav.id;
                            let is_sel = model.selected_favorite_id == Some(fav.id);
                            let view_ent_conn = cx.entity();
                            let view_ent_ed = cx.entity();
                            let view_ent_rm = cx.entity();
                            div()
                                .id(("srv-fav-row", ix))
                                .p(px(8.))
                                .rounded(px(6.))
                                .bg(if is_sel {
                                    palette.selection_bg
                                } else {
                                    palette.surface_alt_bg
                                })
                                .border_1()
                                .border_color(if is_sel {
                                    palette.accent
                                } else {
                                    palette.border_subtle
                                })
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .on_click(cx.listener(
                                    move |v, ev: &gpui::ClickEvent, window, cx| {
                                        v.state.servers_view.selected_favorite_id = Some(fav_edit);
                                        if ev.click_count() >= 2 {
                                            v.connect_with_favorite(&fav_conn, window, cx);
                                        } else {
                                            cx.notify();
                                        }
                                    },
                                ))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.))
                                        .overflow_hidden()
                                        .child(render_icon(
                                            IconKind::Server,
                                            16.0,
                                            palette.remote_tint,
                                        ))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .overflow_hidden()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                                        .text_color(palette.text_primary)
                                                        .truncate()
                                                        .child(fav.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(palette.text_secondary)
                                                        .truncate()
                                                        .child(
                                                            if crate::state::is_oauth_cloud_protocol(
                                                                fav.protocol,
                                                            ) {
                                                                format!(
                                                                    "{} (OAuth 2.0)",
                                                                    fav.protocol
                                                                        .family()
                                                                        .display_name()
                                                                )
                                                            } else if crate::state::is_b2_protocol(
                                                                fav.protocol,
                                                            ) {
                                                                if let Some(bucket) =
                                                                    crate::state::b2_bucket_from_path(
                                                                        fav.initial_path.as_deref(),
                                                                    )
                                                                {
                                                                    format!("Backblaze B2 · {bucket}")
                                                                } else {
                                                                    format!(
                                                                        "Backblaze B2 · {}",
                                                                        fav.host
                                                                    )
                                                                }
                                                            } else {
                                                                format!(
                                                                    "{}://{}:{}",
                                                                    fav.protocol
                                                                        .family()
                                                                        .display_name(),
                                                                    fav.host,
                                                                    fav.port
                                                                )
                                                            },
                                                        ),
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(render_button(
                                            ("srv-row-conn", ix),
                                            "Connect",
                                            ButtonVariant::Primary,
                                            false,
                                            palette,
                                            move |window, cx| {
                                                let f = fav.clone();
                                                view_ent_conn.update(cx, |v, cx| {
                                                    v.connect_with_favorite(&f, window, cx);
                                                });
                                            },
                                        ))
                                        .child(render_button(
                                            ("srv-row-edit", ix),
                                            "Edit",
                                            ButtonVariant::Secondary,
                                            false,
                                            palette,
                                            move |window, cx| {
                                                view_ent_ed.update(cx, |v, cx| {
                                                    v.state
                                                        .favorites_editor
                                                        .load_selected_into_draft(fav_edit);
                                                    v.open_sheet(
                                                        ActiveSheet::FavoritesEditor,
                                                        window,
                                                        cx,
                                                    );
                                                });
                                            },
                                        ))
                                        .child(render_button(
                                            ("srv-row-del", ix),
                                            "Delete",
                                            ButtonVariant::Danger,
                                            false,
                                            palette,
                                            move |window, cx| {
                                                view_ent_rm.update(cx, |v, cx| {
                                                    v.delete_favorite_record(fav_del, window, cx);
                                                });
                                            },
                                        )),
                                )
                        })),
                ),
        );

    let footer = render_button(
        "srv-done-btn",
        "Done",
        ButtonVariant::Secondary,
        false,
        palette,
        move |window, cx| {
            view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
        },
    );

    render_modal_overlay(
        "servers-view-modal",
        "Servers & Favorites",
        760.0,
        620.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_favorites_editor_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let ed = view.state.favorites_editor.clone();
    let ssh_keys = view.state.preferences.ssh_keys.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_save = cx.entity();
    let view_ent_grp = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        // TRProtocolCollectionViewItem.nib parity: protocol collection grid
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_secondary)
                        .child("PROTOCOL"),
                )
                .child(
                    div().flex().flex_row().flex_wrap().gap(px(5.)).children(
                        ProtocolKind::all_variants()
                            .iter()
                            .copied()
                            .filter(|&pk| is_protocol_enabled_in_ui(pk))
                            .enumerate()
                            .map(|(ix, pk)| {
                                let active = ed.draft_protocol.0 == pk;
                                div()
                                    .id(("fav-proto-item", ix))
                                    .px(px(8.))
                                    .py(px(4.))
                                    .rounded(px(5.))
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
                                    .text_color(if active {
                                        palette.text_on_accent
                                    } else {
                                        palette.text_primary
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |v, _, window, cx| {
                                        v.state.favorites_editor.draft_protocol =
                                            ProtocolKindDraft(pk);
                                        v.state.favorites_editor.draft_port = pk.default_port();
                                        if crate::state::is_oauth_cloud_protocol(pk) {
                                            v.state.favorites_editor.draft_host.clear();
                                            v.state.favorites_editor.draft_username.clear();
                                            v.inputs.fav_host.update(cx, |inp, cx| {
                                                inp.set_text(String::new(), cx);
                                            });
                                            v.inputs.fav_username.update(cx, |inp, cx| {
                                                inp.set_text(String::new(), cx);
                                            });
                                        } else if crate::state::is_b2_protocol(pk)
                                            && !crate::state::is_explicit_b2_endpoint(
                                                &v.state.favorites_editor.draft_host,
                                            )
                                        {
                                            v.state.favorites_editor.draft_host =
                                                crate::state::DEFAULT_B2_HOST.to_string();
                                            v.inputs.fav_host.update(cx, |inp, cx| {
                                                inp.set_text(
                                                    crate::state::DEFAULT_B2_HOST.to_string(),
                                                    cx,
                                                );
                                            });
                                        } else if !crate::state::is_b2_protocol(pk)
                                            && v.state.favorites_editor.draft_host.trim()
                                                == crate::state::DEFAULT_B2_HOST
                                        {
                                            v.state.favorites_editor.draft_host.clear();
                                            v.inputs.fav_host.update(cx, |inp, cx| {
                                                inp.set_text(String::new(), cx);
                                            });
                                        }
                                        v.inputs.fav_port.update(cx, |inp, cx| {
                                            inp.set_text(pk.default_port().to_string(), cx);
                                        });
                                        let _ = window;
                                        cx.notify();
                                    }))
                                    .child(protocol_short_label(pk))
                            }),
                    ),
                )
                .child(
                    div()
                        .mt(px(4.))
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child("INCOMING (DISABLED)"),
                )
                .child(
                    div().flex().flex_row().flex_wrap().gap(px(5.)).children(
                        ProtocolKind::all_variants()
                            .iter()
                            .copied()
                            .filter(|&pk| !is_protocol_enabled_in_ui(pk))
                            .enumerate()
                            .map(|(ix, pk)| {
                                div()
                                    .id(("fav-proto-disabled", ix))
                                    .px(px(8.))
                                    .py(px(4.))
                                    .rounded(px(5.))
                                    .bg(palette.surface_alt_bg)
                                    .border_1()
                                    .border_color(palette.border_subtle)
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .opacity(0.45)
                                    .cursor_default()
                                    .child(protocol_short_label(pk))
                            }),
                    ),
                ),
        )
        .child(render_field_row(
            "Favorite Name",
            palette,
            view.inputs.fav_name.clone(),
        ))
        .when(
            !crate::state::is_oauth_cloud_protocol(ed.draft_protocol.0)
                && !crate::state::is_b2_protocol(ed.draft_protocol.0),
            |col| {
                col.child(render_field_row(
                    "Server / Host",
                    palette,
                    view.inputs.fav_host.clone(),
                ))
                .child(render_field_row(
                    "Port",
                    palette,
                    view.inputs.fav_port.clone(),
                ))
                .child(render_field_row(
                    "Username",
                    palette,
                    view.inputs.fav_username.clone(),
                ))
                .child(render_field_row(
                    "Password / Token",
                    palette,
                    view.inputs.fav_secret.clone(),
                ))
            },
        )
        .when(crate::state::is_b2_protocol(ed.draft_protocol.0), |col| {
            col.child(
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
                            .child("BACKBLAZE B2"),
                    )
                    .child(render_field_row(
                        "Key ID",
                        palette,
                        view.inputs.fav_username.clone(),
                    ))
                    .child(render_field_row(
                        "Application Key",
                        palette,
                        view.inputs.fav_secret.clone(),
                    ))
                    .child(render_field_row(
                        "Auth Endpoint",
                        palette,
                        view.inputs.fav_host.clone(),
                    )),
            )
        })
        .when(
            matches!(
                ed.draft_protocol.0.family(),
                rusmit_protocols::ProtocolFamily::GoogleDrive
                    | rusmit_protocols::ProtocolFamily::Dropbox
                    | rusmit_protocols::ProtocolFamily::Box
                    | rusmit_protocols::ProtocolFamily::OneDrive
            ),
            |col| {
                let proto = ed.draft_protocol.0;
                let is_dropbox = proto == ProtocolKind::Dropbox;
                let has_builtin_key = crate::oauth_config::has_default_oauth_client_id(proto);
                let parsed_token = ed.draft_secret.as_deref().and_then(|s| {
                    let t = s.trim();
                    if t.starts_with('{') {
                        serde_json::from_str::<rusmit_protocols::OAuthTokenSet>(t).ok()
                    } else {
                        None
                    }
                });
                let has_refresh = parsed_token
                    .as_ref()
                    .and_then(|ts| ts.refresh_token.as_deref())
                    .is_some_and(|r| !r.trim().is_empty());
                let has_any_token = ed
                    .draft_secret
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let btn_label = if is_dropbox {
                    if has_any_token {
                        "Re-authorize Dropbox…"
                    } else {
                        "Sign in with Dropbox…"
                    }
                } else if has_any_token {
                    "Re-authorize OAuth2…"
                } else {
                    "Authorize OAuth2…"
                };
                let view_ent_fav_oauth = cx.entity();
                let show_manual = !has_builtin_key;
                col.child(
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
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_color(palette.text_secondary)
                                                .child("OAUTH 2.0"),
                                        )
                                        .when(has_builtin_key, |row| {
                                            row.child(render_badge(
                                                "Built-in App Key",
                                                palette.accent_soft,
                                                palette.accent,
                                            ))
                                        })
                                        .when(has_refresh, |row| {
                                            row.child(render_badge(
                                                "Auto-Refresh Ready",
                                                palette.success_soft,
                                                palette.success,
                                            ))
                                        })
                                        .when(!has_refresh && has_any_token, |row| {
                                            row.child(render_badge(
                                                "Token Saved",
                                                palette.success_soft,
                                                palette.success,
                                            ))
                                        }),
                                )
                                .child(render_button(
                                    "fav-oauth-btn",
                                    btn_label,
                                    ButtonVariant::Primary,
                                    false,
                                    palette,
                                    move |window, cx| {
                                        view_ent_fav_oauth.update(cx, |v, cx| {
                                            let pk = v.state.favorites_editor.draft_protocol.0;
                                            v.start_oauth_flow_from(
                                                pk,
                                                ActiveSheet::FavoritesEditor,
                                                window,
                                                cx,
                                            );
                                        });
                                    },
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(if has_refresh {
                                    "Account authorized with refresh token — click Save Favorite to store securely in Keychain."
                                } else if has_builtin_key {
                                    "Click Sign in with Dropbox… to link your account, then Save Favorite."
                                } else {
                                    "Enter Client ID and click Authorize OAuth2…, or paste a manual Access Token below."
                                }),
                        )
                        .when(show_manual, |box_col| {
                            box_col
                                .child(render_field_row(
                                    if is_dropbox {
                                        "App Key (Client ID)"
                                    } else {
                                        "Client ID"
                                    },
                                    palette,
                                    view.inputs.conn_oauth_client_id.clone(),
                                ))
                                .child(render_field_row(
                                    "Access Token",
                                    palette,
                                    view.inputs.fav_secret.clone(),
                                ))
                        }),
                )
            },
        )
        .child(render_field_row(
            if crate::state::is_b2_protocol(ed.draft_protocol.0) {
                "Bucket / Initial Path"
            } else {
                "Initial Path"
            },
            palette,
            view.inputs.fav_initial_path.clone(),
        ))
        // KeyChooserView.nib parity: quick SSH key selection when SFTP
        .when(ed.draft_protocol.0 == ProtocolKind::Sftp, |col| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.surface_alt_bg)
                    .border_1()
                    .border_color(palette.border_subtle)
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(palette.text_secondary)
                            .child("SSH Key Chooser"),
                    )
                    .when(ssh_keys.is_empty(), |d| {
                        d.child(div().text_xs().text_color(palette.text_muted).child(
                            "No SSH keys loaded. Add or generate keys in Preferences -> Keys.",
                        ))
                    })
                    .children(ssh_keys.iter().enumerate().map(|(ix, key)| {
                        let key_path = key
                            .path
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_else(|| key.label.clone());
                        let is_selected = ed.ssh_key_path.as_deref() == Some(&key_path);
                        div()
                            .id(("fav-key-pick", ix))
                            .px(px(8.))
                            .py(px(4.))
                            .rounded(px(4.))
                            .bg(if is_selected {
                                palette.selection_bg
                            } else {
                                palette.surface_bg
                            })
                            .border_1()
                            .border_color(palette.border_subtle)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .cursor_pointer()
                            .on_click(cx.listener(move |v, _, _, cx| {
                                if v.state.favorites_editor.ssh_key_path.as_deref()
                                    == Some(&key_path)
                                {
                                    v.state.favorites_editor.ssh_key_path = None;
                                } else {
                                    v.state.favorites_editor.ssh_key_path = Some(key_path.clone());
                                }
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
                                    .child(render_icon(IconKind::Key, 12.0, palette.accent))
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
                            .child(
                                div()
                                    .max_w(px(190.))
                                    .flex_none()
                                    .px(px(7.))
                                    .py(px(2.))
                                    .rounded(px(10.))
                                    .bg(palette.badge_bg)
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .truncate()
                                    .child(key.fingerprint_sha256.clone()),
                            )
                    })),
            )
        })
        // Group selector + quick create group
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format!(
                            "Group: {}",
                            ed.selected_group_id
                                .and_then(|gid| ed.groups.iter().find(|g| g.id == gid))
                                .map(|g| g.name.as_str())
                                .unwrap_or("Ungrouped")
                        )),
                )
                .child(render_button(
                    "fav-new-group-btn",
                    "New Group",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent_grp.update(cx, |v, cx| {
                            let n = v.state.favorites_editor.groups.len() + 1;
                            if let Ok(grp) = FavoriteGroup::new(format!("Group {n}"), None) {
                                let gid = grp.id;
                                v.state.favorites_editor.selected_group_id = Some(gid);
                                v.state.favorites_editor.groups.push(grp.clone());
                                let bridge = v.engine.clone();
                                v.spawn_engine(
                                    window,
                                    cx,
                                    async move { bridge.save_group(grp).await },
                                    |_, _, _, _| {},
                                );
                                cx.notify();
                            }
                        });
                    },
                )),
        )
        .when_some(ed.validation_error, |col, err| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.danger_soft)
                    .text_xs()
                    .text_color(palette.danger)
                    .child(err),
            )
        });

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "fav-cancel-btn",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| {
                    v.state.favorites_editor.discard_draft();
                    v.focus_handle.focus(window, cx);
                    v.sync_inputs_from_state(window, cx);
                    v.open_sheet(ActiveSheet::Servers, window, cx);
                });
            },
        ))
        .child(render_button(
            "fav-save-btn",
            "Save Favorite",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_save.update(cx, |v, cx| v.save_favorite_from_editor(window, cx));
            },
        ));

    render_modal_overlay(
        "favorites-editor-modal",
        if ed.selected_id.is_some() {
            "Edit Favorite"
        } else {
            "New Favorite"
        },
        620.0,
        620.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

/// Returns whether a protocol has been verified against a live service or real Docker server
/// and is enabled for selection in the desktop UI. Unverified (mock-only) protocols remain
/// disabled as "Incoming" until verified against real endpoints.
pub fn is_protocol_enabled_in_ui(pk: ProtocolKind) -> bool {
    matches!(
        pk,
        ProtocolKind::Sftp
            | ProtocolKind::Ftp
            | ProtocolKind::FtpExplicitTls
            | ProtocolKind::WebDav
            | ProtocolKind::WebDavHttps
            | ProtocolKind::S3
            | ProtocolKind::B2
            | ProtocolKind::Azure
            | ProtocolKind::Dropbox
    )
}

pub fn protocol_short_label(pk: ProtocolKind) -> &'static str {
    match pk {
        ProtocolKind::Sftp => ProtocolKind::LABEL_SFTP,
        ProtocolKind::Ftp => ProtocolKind::LABEL_FTP,
        ProtocolKind::FtpExplicitTls => "FTPS Explicit",
        ProtocolKind::FtpImplicitTls => "FTPS Implicit",
        ProtocolKind::WebDav => "WebDAV",
        ProtocolKind::WebDavHttps => "WebDAV HTTPS",
        ProtocolKind::S3 => "Amazon S3",
        ProtocolKind::S3IamRole => "S3 IAM Role",
        ProtocolKind::DreamObjects => "DreamObjects",
        ProtocolKind::B2 => "Backblaze B2",
        ProtocolKind::Azure => "Azure",
        ProtocolKind::OpenStackSwift => "Swift",
        ProtocolKind::RackspaceCloudFiles => "Rackspace",
        ProtocolKind::GoogleDrive => "Google Drive",
        ProtocolKind::Dropbox => "Dropbox",
        ProtocolKind::Box => "Box",
        ProtocolKind::OneDrive => "OneDrive",
        ProtocolKind::OneDriveForBusiness => "OneDrive Biz",
    }
}

impl RootWindowView {
    pub fn save_favorite_from_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ed = &mut self.state.favorites_editor;
        let is_oauth = crate::state::is_oauth_cloud_protocol(ed.draft_protocol.0);
        let is_b2 = crate::state::is_b2_protocol(ed.draft_protocol.0);
        let raw_host = ed.draft_host.trim();
        let host = if is_oauth {
            ed.draft_protocol.0.family().canonical_id().to_string()
        } else if is_b2 {
            if crate::state::is_explicit_b2_endpoint(raw_host) {
                raw_host.to_string()
            } else {
                crate::state::DEFAULT_B2_HOST.to_string()
            }
        } else if !raw_host.is_empty() {
            raw_host.to_string()
        } else {
            ed.validation_error = Some("Host/endpoint cannot be empty".to_string());
            cx.notify();
            return;
        };
        let normalized_b2_path = if is_b2 && !ed.draft_initial_path.trim().is_empty() {
            Some(crate::state::normalize_b2_initial_path(
                "",
                &ed.draft_initial_path,
            ))
        } else {
            None
        };
        let b2_bucket_label = if is_b2 {
            crate::state::b2_bucket_from_path(normalized_b2_path.as_deref())
        } else {
            None
        };
        let default_name = if is_oauth {
            protocol_short_label(ed.draft_protocol.0)
        } else if is_b2 {
            b2_bucket_label.as_deref().unwrap_or("Backblaze B2")
        } else {
            host.as_str()
        };
        let name = ed
            .draft_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name)
            .to_string();
        let mut rec = FavoriteRecord::new(name, ed.draft_protocol.0, host);
        if let Some(id) = ed.selected_id {
            rec.id = id;
        }
        rec.port = ed.draft_port;
        if !is_oauth && !ed.draft_username.trim().is_empty() {
            rec.username = Some(ed.draft_username.trim().to_string());
        }
        if let Some(b2_path) = normalized_b2_path {
            rec.initial_path = Some(b2_path);
        } else if !ed.draft_initial_path.trim().is_empty() {
            rec.initial_path = Some(ed.draft_initial_path.trim().to_string());
        }
        rec.group_id = ed.selected_group_id;
        let secret = ed.draft_secret.clone();
        let ssh_key_path = ed.ssh_key_path.clone();
        ed.validation_error = None;

        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                let saved = bridge.save_favorite(rec, secret.as_deref()).await?;
                bridge.save_favorite_ssh_key(saved.id, ssh_key_path.as_deref())?;
                let snap = bridge.load_favorites_snapshot().await?;
                Ok::<_, rusmit_core::RusmitError>((saved.id, ssh_key_path, snap))
            },
            |this, res, window, cx| match res {
                Ok((saved_id, ssh_key_path, snap)) => {
                    this.state
                        .favorites_editor
                        .set_favorite_ssh_key(saved_id, ssh_key_path);
                    this.apply_favorites_snapshot(snap);
                    this.state.favorites_editor.discard_draft();
                    this.focus_handle.focus(window, cx);
                    this.sync_inputs_from_state(window, cx);
                    this.open_sheet(ActiveSheet::Servers, window, cx);
                    this.set_status("Saved favorite", false);
                }
                Err(e) => {
                    this.state.favorites_editor.validation_error = Some(e.to_string());
                }
            },
        );
    }

    pub fn delete_favorite_record(
        &mut self,
        id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                bridge.delete_favorite(id).await?;
                bridge.load_favorites_snapshot().await
            },
            |this, res, _, _| match res {
                Ok(snap) => {
                    this.apply_favorites_snapshot(snap);
                    this.set_status("Deleted favorite", false);
                }
                Err(e) => this.set_status(format!("Delete favorite failed: {e}"), true),
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn protocol_short_label_covers_all_variants_uniquely() {
        let expected = [
            (ProtocolKind::Sftp, "SFTP"),
            (ProtocolKind::Ftp, "FTP"),
            (ProtocolKind::FtpExplicitTls, "FTPS Explicit"),
            (ProtocolKind::FtpImplicitTls, "FTPS Implicit"),
            (ProtocolKind::WebDav, "WebDAV"),
            (ProtocolKind::WebDavHttps, "WebDAV HTTPS"),
            (ProtocolKind::S3, "Amazon S3"),
            (ProtocolKind::S3IamRole, "S3 IAM Role"),
            (ProtocolKind::DreamObjects, "DreamObjects"),
            (ProtocolKind::B2, "Backblaze B2"),
            (ProtocolKind::Azure, "Azure"),
            (ProtocolKind::OpenStackSwift, "Swift"),
            (ProtocolKind::RackspaceCloudFiles, "Rackspace"),
            (ProtocolKind::GoogleDrive, "Google Drive"),
            (ProtocolKind::Dropbox, "Dropbox"),
            (ProtocolKind::Box, "Box"),
            (ProtocolKind::OneDrive, "OneDrive"),
            (ProtocolKind::OneDriveForBusiness, "OneDrive Biz"),
        ];
        assert_eq!(expected.len(), ProtocolKind::all_variants().len());

        let actual: Vec<&str> = expected
            .iter()
            .map(|(pk, _)| protocol_short_label(*pk))
            .collect();
        let wanted: Vec<&str> = expected.iter().map(|(_, lbl)| *lbl).collect();
        assert_eq!(actual, wanted);

        let unique: HashSet<&str> = actual.iter().copied().collect();
        assert_eq!(unique.len(), ProtocolKind::all_variants().len());

        let enabled: Vec<ProtocolKind> = ProtocolKind::all_variants()
            .iter()
            .copied()
            .filter(|&pk| is_protocol_enabled_in_ui(pk))
            .collect();
        assert_eq!(
            enabled,
            vec![
                ProtocolKind::Ftp,
                ProtocolKind::FtpExplicitTls,
                ProtocolKind::Sftp,
                ProtocolKind::WebDav,
                ProtocolKind::WebDavHttps,
                ProtocolKind::S3,
                ProtocolKind::B2,
                ProtocolKind::Azure,
                ProtocolKind::Dropbox,
            ]
        );
        assert!(is_protocol_enabled_in_ui(ProtocolKind::B2));
        assert!(!is_protocol_enabled_in_ui(ProtocolKind::GoogleDrive));
        assert!(!is_protocol_enabled_in_ui(ProtocolKind::OneDrive));
        assert!(!is_protocol_enabled_in_ui(ProtocolKind::Box));
        assert!(!is_protocol_enabled_in_ui(ProtocolKind::OpenStackSwift));
    }
}
