use crate::state::{ActiveSheet, SelectedPane};
use crate::ui::RootWindowView;
use crate::ui::servers_view::{is_protocol_enabled_in_ui, protocol_short_label};
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, render_badge, render_button, render_checkbox, render_field_row,
    render_modal_overlay, render_toggle_switch,
};
use gpui::{AnyElement, ClipboardItem, Context, Window, div, prelude::*, px};
use rusmit_core::TrustDecision;
use rusmit_protocols::{AzureStorageMode, ProtocolFamily, ProtocolKind, SwiftAuthMode};

pub fn render_connect_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let sheet = view.state.connect_sheet.clone();
    let family = sheet.protocol.family();
    let is_oauth_drive = matches!(
        family,
        ProtocolFamily::GoogleDrive
            | ProtocolFamily::Dropbox
            | ProtocolFamily::Box
            | ProtocolFamily::OneDrive
    );
    let view_ent_cancel = cx.entity();
    let view_ent_conn = cx.entity();
    let view_ent_regions = cx.entity();
    let view_ent_bucket = cx.entity();
    let view_ent_oauth = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        // Protocol switcher: verified protocols enabled, unverified protocols disabled as Incoming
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
                    div().flex().flex_row().flex_wrap().gap(px(4.)).children(
                        ProtocolKind::all_variants()
                            .iter()
                            .copied()
                            .filter(|&pk| is_protocol_enabled_in_ui(pk))
                            .enumerate()
                            .map(|(ix, pk)| {
                                let active = sheet.protocol == pk;
                                div()
                                    .id(("conn-proto", ix))
                                    .px(px(7.))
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
                                    .on_click(cx.listener(move |v, _, _, cx| {
                                        v.state.connect_sheet.set_protocol(pk);
                                        let host_txt = v.state.connect_sheet.host.clone();
                                        let user_txt = v.state.connect_sheet.username.clone();
                                        let fav_txt = v.state.connect_sheet.favorite_name.clone();
                                        v.inputs.conn_host.update(cx, |inp, cx| {
                                            inp.set_text(host_txt, cx);
                                        });
                                        v.inputs.conn_port.update(cx, |inp, cx| {
                                            inp.set_text(pk.default_port().to_string(), cx);
                                        });
                                        v.inputs.conn_username.update(cx, |inp, cx| {
                                            inp.set_text(user_txt, cx);
                                        });
                                        v.inputs.conn_fav_name.update(cx, |inp, cx| {
                                            inp.set_text(fav_txt, cx);
                                        });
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
                    div().flex().flex_row().flex_wrap().gap(px(4.)).children(
                        ProtocolKind::all_variants()
                            .iter()
                            .copied()
                            .filter(|&pk| !is_protocol_enabled_in_ui(pk))
                            .enumerate()
                            .map(|(ix, pk)| {
                                div()
                                    .id(("conn-proto-disabled", ix))
                                    .px(px(7.))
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
        // Common endpoint fields (hidden for OAuth cloud drives and Backblaze B2 which have dedicated fields)
        .when(!is_oauth_drive && family != ProtocolFamily::B2, |col| {
            col.child(render_field_row(
                "Server / Endpoint",
                palette,
                view.inputs.conn_host.clone(),
            ))
            .child(render_field_row(
                "Port",
                palette,
                view.inputs.conn_port.clone(),
            ))
            .child(render_field_row(
                "Username / Key ID",
                palette,
                view.inputs.conn_username.clone(),
            ))
            .child(render_field_row(
                "Password / Secret",
                palette,
                view.inputs.conn_password.clone(),
            ))
        })
        .child(render_field_row(
            "Initial Path",
            palette,
            view.inputs.conn_initial_path.clone(),
        ))
        // Protocol-specific fields
        .when(family == ProtocolFamily::Sftp, |col| {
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
                            .child("SFTP / SSH OPTIONS"),
                    )
                    .child(render_field_row(
                        "Private Key Path",
                        palette,
                        view.inputs.conn_sftp_key_path.clone(),
                    ))
                    .child(render_field_row(
                        "Key Passphrase",
                        palette,
                        view.inputs.conn_sftp_passphrase.clone(),
                    ))
                    .child(render_field_row(
                        "SSH Config Host",
                        palette,
                        view.inputs.conn_sftp_config_host.clone(),
                    ))
                    .child(render_toggle_switch(
                        "conn-ssh-agent",
                        "Use SSH Agent",
                        sheet.form_fields.use_ssh_agent,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |_, cx| {
                                view_ent.update(cx, |v, cx| {
                                    let f = &mut v.state.connect_sheet.form_fields.use_ssh_agent;
                                    *f = !*f;
                                    cx.notify();
                                });
                            }
                        },
                    )),
            )
        })
        .when(family == ProtocolFamily::Ftp, |col| {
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
                            .child("FTP / FTPS OPTIONS"),
                    )
                    .child(render_field_row(
                        "Filename Encoding",
                        palette,
                        view.inputs.conn_ftp_encoding.clone(),
                    ))
                    .child(render_toggle_switch(
                        "conn-ftp-passive",
                        "Passive Mode (PASV / EPSV)",
                        sheet.form_fields.ftp_passive_mode,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |_, cx| {
                                view_ent.update(cx, |v, cx| {
                                    let f = &mut v.state.connect_sheet.form_fields.ftp_passive_mode;
                                    *f = !*f;
                                    cx.notify();
                                });
                            }
                        },
                    )),
            )
        })
        .when(family == ProtocolFamily::S3, |col| {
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
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(palette.text_secondary)
                                    .child("S3 / OBJECT STORAGE OPTIONS"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(6.))
                                    .child(render_button(
                                        "conn-s3-regions-btn",
                                        "Select Region…",
                                        ButtonVariant::Secondary,
                                        false,
                                        palette,
                                        move |window, cx| {
                                            view_ent_regions.update(cx, |v, cx| {
                                                v.state.s3_regions.selected_region = v
                                                    .state
                                                    .connect_sheet
                                                    .form_fields
                                                    .s3_region
                                                    .clone();
                                                v.open_sheet(ActiveSheet::S3Regions, window, cx);
                                            });
                                        },
                                    ))
                                    .child(render_button(
                                        "conn-new-bucket-btn",
                                        "New Bucket…",
                                        ButtonVariant::Secondary,
                                        false,
                                        palette,
                                        move |window, cx| {
                                            view_ent_bucket.update(cx, |v, cx| {
                                                v.state.new_bucket.protocol =
                                                    v.state.connect_sheet.protocol;
                                                v.open_sheet(ActiveSheet::NewBucket, window, cx);
                                            });
                                        },
                                    )),
                            ),
                    )
                    .child(render_field_row(
                        "Region",
                        palette,
                        view.inputs.conn_s3_region.clone(),
                    ))
                    .child(render_field_row(
                        "Bucket",
                        palette,
                        view.inputs.conn_s3_bucket.clone(),
                    ))
                    .child(render_field_row(
                        "Endpoint Override",
                        palette,
                        view.inputs.conn_s3_endpoint.clone(),
                    ))
                    .child(render_field_row(
                        "Secret Access Key",
                        palette,
                        view.inputs.conn_s3_secret.clone(),
                    ))
                    .child(render_field_row(
                        "AWS Profile",
                        palette,
                        view.inputs.conn_s3_profile.clone(),
                    ))
                    .when(sheet.protocol == ProtocolKind::S3IamRole, |iam| {
                        iam.child(render_field_row(
                            "IAM Role ARN",
                            palette,
                            view.inputs.conn_s3_iam_arn.clone(),
                        ))
                        .child(render_field_row(
                            "STS Session Name",
                            palette,
                            view.inputs.conn_s3_iam_session.clone(),
                        ))
                        .child(render_field_row(
                            "STS Endpoint",
                            palette,
                            view.inputs.conn_s3_sts_endpoint.clone(),
                        ))
                    })
                    .child(render_toggle_switch(
                        "conn-s3-path-style",
                        "Use Path-Style Addressing (MinIO / Local)",
                        sheet.form_fields.s3_path_style,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |_, cx| {
                                view_ent.update(cx, |v, cx| {
                                    let f = &mut v.state.connect_sheet.form_fields.s3_path_style;
                                    *f = !*f;
                                    cx.notify();
                                });
                            }
                        },
                    )),
            )
        })
        .when(family == ProtocolFamily::B2, |col| {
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
                            .child("BACKBLAZE B2 (NATIVE API V4)"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child("Connects to api.backblazeb2.com. Leave Bucket empty for Master/Unrestricted keys, or enter a bucket name for restricted Application Keys."),
                    )
                    .child(render_field_row(
                        "Key ID",
                        palette,
                        view.inputs.conn_b2_key_id.clone(),
                    ))
                    .child(render_field_row(
                        "Application Key",
                        palette,
                        view.inputs.conn_b2_app_key.clone(),
                    ))
                    .child(render_field_row(
                        "Bucket (Optional)",
                        palette,
                        view.inputs.conn_b2_bucket.clone(),
                    )),
            )
        })
        .when(family == ProtocolFamily::Azure, |col| {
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
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(palette.text_secondary)
                                    .child("AZURE STORAGE"),
                            )
                            .child(
                                div().flex().gap(px(6.)).children([
                                    div()
                                        .id(("az-mode", 0usize))
                                        .px(px(8.))
                                        .py(px(3.))
                                        .rounded(px(4.))
                                        .bg(if sheet.form_fields.azure_mode == AzureStorageMode::Blob {
                                            palette.accent
                                        } else {
                                            palette.badge_bg
                                        })
                                        .text_xs()
                                        .text_color(
                                            if sheet.form_fields.azure_mode
                                                == AzureStorageMode::Blob
                                            {
                                                palette.text_on_accent
                                            } else {
                                                palette.text_primary
                                            },
                                        )
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |v, _, _, cx| {
                                            v.state.connect_sheet.form_fields.azure_mode =
                                                AzureStorageMode::Blob;
                                            cx.notify();
                                        }))
                                        .child("Blob Storage"),
                                    div()
                                        .id(("az-mode", 1usize))
                                        .px(px(8.))
                                        .py(px(3.))
                                        .rounded(px(4.))
                                        .bg(palette.badge_bg)
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .opacity(0.45)
                                        .cursor_default()
                                        .child("File Shares (Incoming)"),
                                ]),
                            ),
                    )
                    .child(render_field_row(
                        "Account Name",
                        palette,
                        view.inputs.conn_azure_account.clone(),
                    ))
                    .child(render_field_row(
                        "Container / Share",
                        palette,
                        view.inputs.conn_azure_container.clone(),
                    ))
                    .child(render_field_row(
                        "SAS Token / Key",
                        palette,
                        view.inputs.conn_azure_key.clone(),
                    )),
            )
        })
        .when(family == ProtocolFamily::OpenStackSwift, |col| {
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
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(palette.text_secondary)
                                    .child("OPENSTACK SWIFT / RACKSPACE"),
                            )
                            .child(
                                div().flex().gap(px(4.)).children(
                                    [
                                        (SwiftAuthMode::Auto, "Auto"),
                                        (SwiftAuthMode::AuthV1, "Auth v1"),
                                        (SwiftAuthMode::KeystoneV3, "Keystone v3"),
                                    ]
                                    .into_iter()
                                    .enumerate()
                                    .map(|(ix, (m, lbl))| {
                                        let active = sheet.form_fields.swift_auth_mode == m;
                                        div()
                                            .id(("swift-mode", ix))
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
                                                v.state.connect_sheet.form_fields.swift_auth_mode =
                                                    m;
                                                cx.notify();
                                            }))
                                            .child(lbl)
                                    }),
                                ),
                            ),
                    )
                    .child(render_field_row(
                        "Tenant / Project",
                        palette,
                        view.inputs.conn_swift_tenant.clone(),
                    ))
                    .child(render_field_row(
                        "Region",
                        palette,
                        view.inputs.conn_swift_region.clone(),
                    ))
                    .child(render_field_row(
                        "Container",
                        palette,
                        view.inputs.conn_swift_container.clone(),
                    ))
                    .child(render_field_row(
                        "API Key",
                        palette,
                        view.inputs.conn_swift_api_key.clone(),
                    )),
            )
        })
        .when(is_oauth_drive, |col| {
            let client_id_label = if family == ProtocolFamily::Dropbox {
                "App Key (Client ID)"
            } else {
                "Client ID"
            };
            let has_refresh = sheet
                .form_fields
                .oauth_refresh_token
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
            let has_builtin_key =
                crate::oauth_config::has_default_oauth_client_id(sheet.protocol)
                    && sheet.form_fields.oauth_client_id.trim().is_empty();
            let show_manual_fields = !has_builtin_key;
            let auth_btn_label = if family == ProtocolFamily::Dropbox {
                if has_refresh {
                    "Re-authorize Dropbox…"
                } else {
                    "Sign in with Dropbox…"
                }
            } else {
                "Authorize OAuth2…"
            };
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
                                            .child("OAUTH 2.0 PKCE"),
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
                                    }),
                            )
                            .child(render_button(
                                "conn-oauth-btn",
                                auth_btn_label,
                                ButtonVariant::Primary,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent_oauth.update(cx, |v, cx| {
                                        let protocol = v.state.connect_sheet.protocol;
                                        v.start_oauth_flow_from(
                                            protocol,
                                            ActiveSheet::Connect,
                                            window,
                                            cx,
                                        );
                                    });
                                },
                            )),
                    )
                    .when(family == ProtocolFamily::Dropbox, |box_col| {
                        let hint = if has_builtin_key {
                            if has_refresh {
                                "Dropbox account authorized — click Connect to browse your files."
                            } else {
                                "Click Sign in with Dropbox… to authorize in your browser and return automatically."
                            }
                        } else {
                            "Dropbox: enter App Key (or set DEFAULT_DROPBOX_CLIENT_ID in .env) and click Sign in with Dropbox…."
                        };
                        box_col.child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(hint),
                        )
                    })
                    .when(show_manual_fields, |box_col| {
                        box_col
                            .child(render_field_row(
                                client_id_label,
                                palette,
                                view.inputs.conn_oauth_client_id.clone(),
                            ))
                            .child(render_field_row(
                                "Access Token",
                                palette,
                                view.inputs.conn_oauth_access_token.clone(),
                            ))
                    }),
            )
        })
        // TLS + Favorites options
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(12.))
                .child(render_checkbox(
                    "conn-save-fav",
                    "Save to Favorites",
                    sheet.save_to_favorites,
                    palette,
                    {
                        let view_ent = cx.entity();
                        move |_, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.state.connect_sheet.save_to_favorites =
                                    !v.state.connect_sheet.save_to_favorites;
                                cx.notify();
                            });
                        }
                    },
                ))
                .child(render_checkbox(
                    "conn-insecure-tls",
                    "Allow Self-Signed / Testbed TLS",
                    sheet.insecure_testbed,
                    palette,
                    {
                        let view_ent = cx.entity();
                        move |_, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.state.connect_sheet.insecure_testbed =
                                    !v.state.connect_sheet.insecure_testbed;
                                cx.notify();
                            });
                        }
                    },
                )),
        )
        .when(sheet.save_to_favorites, |col| {
            col.child(render_field_row(
                "Favorite Name",
                palette,
                view.inputs.conn_fav_name.clone(),
            ))
        })
        .when_some(sheet.validation_error.clone(), |col, err| {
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
            "conn-cancel-btn",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| {
                    v.state.connect_sheet.cancel_draft();
                    v.focus_handle.focus(window, cx);
                    v.sync_inputs_from_state(window, cx);
                    v.close_active_sheet(window, cx);
                });
            },
        ))
        .child(render_button(
            "conn-submit-btn",
            if sheet.connecting {
                "Connecting…"
            } else {
                "Connect"
            },
            ButtonVariant::Primary,
            sheet.connecting,
            palette,
            move |window, cx| {
                view_ent_conn.update(cx, |v, cx| v.submit_connect_sheet(window, cx));
            },
        ));

    render_modal_overlay(
        "connect-sheet-modal",
        "Connect to Server",
        650.0,
        660.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_new_bucket_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let nb = view.state.new_bucket.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_create = cx.entity();

    let body =
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(10.))
            .child(render_field_row(
                "Bucket / Container Name",
                palette,
                view.inputs.new_bucket_name.clone(),
            ))
            .child(render_field_row(
                "Region",
                palette,
                view.inputs.new_bucket_region.clone(),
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
                            .child("Access Control"),
                    )
                    .children(["private", "public-read"].into_iter().enumerate().map(
                        |(ix, acl)| {
                            let active = nb.acl == acl;
                            div()
                                .id(("nb-acl", ix))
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
                                    v.state.new_bucket.acl = acl.to_string();
                                    cx.notify();
                                }))
                                .child(acl)
                        },
                    )),
            )
            .when_some(nb.error, |col, err| {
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
            "nb-cancel-btn",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx));
            },
        ))
        .child(render_button(
            "nb-create-btn",
            if nb.creating {
                "Creating…"
            } else {
                "Create Bucket"
            },
            ButtonVariant::Primary,
            nb.creating,
            palette,
            move |window, cx| {
                view_ent_create.update(cx, |v, cx| {
                    if let Err(err) = v.state.new_bucket.validate() {
                        v.state.new_bucket.error = Some(err.to_string());
                        cx.notify();
                        return;
                    }
                    let bucket = v.state.new_bucket.bucket_name.trim().to_string();
                    let region = v.state.new_bucket.region.trim().to_string();
                    let tab = v.state.active_window().dual_pane.active_tab();
                    let tab_id = tab.id;
                    let side = SelectedPane::Right;
                    let cancel = tab.new_child_cancel();
                    v.state.new_bucket.creating = true;
                    v.state.new_bucket.error = None;
                    let bridge = v.engine.clone();
                    let bucket_for_async = bucket.clone();
                    let region_for_async = region.clone();
                    v.spawn_engine(
                        window,
                        cx,
                        async move {
                            let reg_opt = if region_for_async.is_empty() {
                                None
                            } else {
                                Some(region_for_async.as_str())
                            };
                            bridge
                                .create_remote_bucket_or_dir(
                                    tab_id,
                                    side,
                                    &bucket_for_async,
                                    reg_opt,
                                    &cancel,
                                )
                                .await
                        },
                        move |this, res, window, cx| {
                            this.state.new_bucket.creating = false;
                            match res {
                                Ok(created_path) => {
                                    this.state.connect_sheet.form_fields.s3_bucket = bucket.clone();
                                    if !region.is_empty() {
                                        this.state.connect_sheet.form_fields.s3_region =
                                            region.clone();
                                    }
                                    this.state.new_bucket.error = None;
                                    this.focus_handle.focus(window, cx);
                                    this.sync_inputs_from_state(window, cx);
                                    this.open_sheet(ActiveSheet::Connect, window, cx);
                                    this.refresh_pane(SelectedPane::Right, window, cx);
                                    this.set_status(
                                        format!(
                                            "Created bucket '{}' ({})",
                                            bucket,
                                            created_path.as_str()
                                        ),
                                        false,
                                    );
                                }
                                Err(err) => {
                                    this.state.new_bucket.error = Some(err.to_string());
                                    this.set_status(format!("Create bucket failed: {err}"), true);
                                }
                            }
                        },
                    );
                });
            },
        ));

    render_modal_overlay(
        "new-bucket-modal",
        "New Bucket / Container",
        460.0,
        380.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| {
                view_ent.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx))
            }
        },
        body,
        footer,
    )
}

pub fn render_s3_regions_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.s3_regions.clone();
    let regions: Vec<_> = model.filtered_regions().into_iter().cloned().collect();
    let view_ent_cancel = cx.entity();
    let view_ent_ok = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .child(view.inputs.s3_region_filter.clone()),
        )
        .child(
            div()
                .id("s3-regions-list")
                .w_full()
                .max_h(px(280.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(4.))
                .children(regions.into_iter().enumerate().map(|(ix, reg)| {
                    let active = model.selected_region == reg.code;
                    let code = reg.code.clone();
                    div()
                        .id(("s3-reg-row", ix))
                        .px(px(10.))
                        .py(px(6.))
                        .rounded(px(5.))
                        .bg(if active {
                            palette.selection_bg
                        } else {
                            palette.surface_alt_bg
                        })
                        .border_1()
                        .border_color(if active {
                            palette.accent
                        } else {
                            palette.border_subtle
                        })
                        .flex()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .on_click(cx.listener(move |v, _, _, cx| {
                            v.state.s3_regions.selected_region = code.clone();
                            cx.notify();
                        }))
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .child(reg.display_name),
                        )
                        .child(render_badge(
                            reg.code,
                            palette.badge_bg,
                            palette.text_secondary,
                        ))
                })),
        );

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "s3r-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx));
            },
        ))
        .child(render_button(
            "s3r-apply",
            "Use Region",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_ok.update(cx, |v, cx| {
                    let sel = v.state.s3_regions.selected_region.clone();
                    v.state.connect_sheet.form_fields.s3_region = sel.clone();
                    v.state.preferences.default_s3_region = sel.clone();
                    v.focus_handle.focus(window, cx);
                    v.sync_inputs_from_state(window, cx);
                    v.open_sheet(ActiveSheet::Connect, window, cx);
                });
            },
        ));

    render_modal_overlay(
        "s3-regions-modal",
        "AWS S3 Regions",
        460.0,
        460.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| {
                view_ent.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx))
            }
        },
        body,
        footer,
    )
}

pub fn render_password_prompt_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let prompt = view.state.password_prompt.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_ok = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(div().text_xs().text_color(palette.text_secondary).child(
            if prompt.prompt_label.is_empty() {
                format!("Enter password for {}", prompt.username)
            } else {
                prompt.prompt_label
            },
        ))
        .child(render_field_row(
            "Password",
            palette,
            view.inputs.prompt_password.clone(),
        ))
        .child(render_checkbox(
            "pw-save-keychain",
            "Remember in Keychain",
            prompt.save_in_keychain,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        v.state.password_prompt.save_in_keychain =
                            !v.state.password_prompt.save_in_keychain;
                        cx.notify();
                    });
                }
            },
        ));

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "pw-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| {
                    v.state.password_prompt.cancelled = true;
                    v.close_active_sheet(window, cx);
                });
            },
        ))
        .child(render_button(
            "pw-ok",
            "OK",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_ok.update(cx, |v, cx| {
                    v.state.password_prompt.submitted = true;
                    let pw = v.state.password_prompt.password.clone();
                    v.state.connect_sheet.password_or_token = Some(pw);
                    v.close_active_sheet(window, cx);
                    v.submit_connect_sheet(window, cx);
                });
            },
        ));

    let title = if prompt.title.is_empty() {
        "Authentication Required".to_string()
    } else {
        prompt.title.clone()
    };

    render_modal_overlay(
        "password-prompt-modal",
        title,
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

pub fn render_certificate_trust_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let cert = view.state.certificate_sheet.clone();
    let is_ssh = cert.issuer.contains("SSH");
    let view_ent_reject = cx.entity();
    let view_ent_trust = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(render_icon(IconKind::Warning, 24.0, palette.warning))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_primary)
                        .child(if is_ssh {
                            format!(
                                "Verify unknown SSH host key for {}:{}",
                                cert.host, cert.port
                            )
                        } else {
                            format!("Cannot verify certificate for {}:{}", cert.host, cert.port)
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
                .gap(px(4.))
                .text_xs()
                .text_color(palette.text_secondary)
                .child(format!("Subject: {}", cert.subject))
                .child(format!("Issuer: {}", cert.issuer))
                .child(format!("SHA-256: {}", cert.sha256_fingerprint))
                .child(format!(
                    "Valid: {} -> {}",
                    cert.valid_from, cert.valid_until
                ))
                .child(format!("Reason: {}", cert.reason)),
        )
        .child(render_checkbox(
            "cert-always-trust",
            if is_ssh {
                "Remember this host key in ~/.ssh/known_hosts"
            } else {
                "Always trust this certificate fingerprint"
            },
            cert.always_trust,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        v.state.certificate_sheet.always_trust =
                            !v.state.certificate_sheet.always_trust;
                        cx.notify();
                    });
                }
            },
        ));

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "cert-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_reject.update(cx, |v, cx| {
                    v.state.certificate_sheet.decision = Some(TrustDecision::Untrusted {
                        reason: "Rejected by user".to_string(),
                    });
                    v.open_sheet(ActiveSheet::Connect, window, cx);
                });
            },
        ))
        .child(render_button(
            "cert-trust",
            "Trust & Connect",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_trust.update(cx, |v, cx| {
                    let policy = v.state.certificate_sheet.accept_policy();
                    let always_trust = v.state.certificate_sheet.always_trust;
                    let host = v.state.certificate_sheet.host.clone();
                    let port = v.state.certificate_sheet.port;
                    let expected_fp = v.state.certificate_sheet.sha256_fingerprint.clone();
                    v.state.certificate_sheet.decision = Some(TrustDecision::Trusted);
                    v.state.connect_sheet.trust_policy = policy;
                    if is_ssh && always_trust && !v.engine.is_isolated() {
                        let bridge = v.engine.clone();
                        let cancel = v
                            .state
                            .active_window()
                            .dual_pane
                            .active_tab()
                            .new_child_cancel();
                        v.spawn_engine(
                            window,
                            cx,
                            async move {
                                let _ = bridge
                                    .trust_and_record_ssh_host_key(
                                        &host,
                                        port,
                                        Some(&expected_fp),
                                        &cancel,
                                    )
                                    .await;
                            },
                            |_, _, _, _| {},
                        );
                    }
                    v.open_sheet(ActiveSheet::Connect, window, cx);
                    v.submit_connect_sheet(window, cx);
                });
            },
        ));

    render_modal_overlay(
        "cert-trust-modal",
        if is_ssh {
            "Verify SSH Host Key"
        } else {
            "Verify Server Certificate"
        },
        480.0,
        420.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| {
                view_ent.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx))
            }
        },
        body,
        footer,
    )
}

pub fn render_oauth_status_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let oauth = view.state.oauth_sheet.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_back = cx.entity();
    let view_ent_copy = cx.entity();
    let view_ent_open = cx.entity();
    let view_ent_loopback = cx.entity();
    let view_ent_exchange = cx.entity();
    let view_ent_mode = cx.entity();
    let is_copy_code_mode = oauth.redirect_uri.trim().is_empty();
    let is_custom_scheme = oauth.redirect_uri.starts_with("x-rusmit-oauth://");

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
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
                        .gap(px(8.))
                        .child(render_icon(IconKind::Cloud, 22.0, palette.accent))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_primary)
                                .child(format!(
                                    "OAuth 2.0 PKCE — {}",
                                    protocol_short_label(oauth.provider)
                                )),
                        ),
                )
                .when(oauth.provider == ProtocolKind::Dropbox, |row| {
                    let toggle_label = if is_copy_code_mode {
                        "Use App Redirect"
                    } else {
                        "No Redirect (Copy Code)"
                    };
                    row.child(render_button(
                        "oauth-mode-toggle",
                        toggle_label,
                        ButtonVariant::Secondary,
                        oauth.completed,
                        palette,
                        move |_, cx| {
                            view_ent_mode.update(cx, |v, cx| {
                                if let Some(prev) = v.oauth_cancel_token.take() {
                                    prev.cancel();
                                }
                                let next_redirect = if v.state.oauth_sheet.redirect_uri.trim().is_empty() {
                                    crate::oauth_config::OAUTH_CUSTOM_REDIRECT_URI
                                } else {
                                    ""
                                };
                                let protocol = v.state.connect_sheet.protocol;
                                let form_fields = v.state.connect_sheet.form_fields.clone();
                                v.state.oauth_sheet.reset();
                                if let Err(err) = v.engine.prepare_oauth_sheet_with_redirect(
                                    protocol,
                                    &form_fields,
                                    next_redirect,
                                    &mut v.state.oauth_sheet,
                                ) {
                                    v.state.oauth_sheet.provider = protocol;
                                    v.state.oauth_sheet.in_progress = false;
                                    v.state.oauth_sheet.error = Some(err.to_string());
                                }
                                cx.notify();
                            });
                        },
                    ))
                }),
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
                .gap(px(4.))
                .text_xs()
                .text_color(palette.text_secondary)
                .child(if is_copy_code_mode {
                    "Redirect URI: None (Dropbox displays code directly on web — no Redirect URI setup needed)".to_string()
                } else {
                    format!("Redirect URI: {}", oauth.redirect_uri)
                })
                .when(oauth.provider == ProtocolKind::Dropbox, |col| {
                    col.child("Dropbox App Console permissions: files.metadata.read, files.metadata.write, files.content.read, files.content.write")
                })
                .child(format!(
                    "Status: {}",
                    if oauth.completed {
                        "Authorized"
                    } else if is_copy_code_mode {
                        "Click Open in Browser → Allow on Dropbox → copy the code shown and paste below"
                    } else if is_custom_scheme {
                        "Click Authorize in Browser → Allow on Dropbox → returns directly to Rusmit"
                    } else if oauth.in_progress {
                        "Ready — click Authorize in Browser or paste code / callback URL below"
                    } else {
                        "Idle"
                    }
                ))
                .when_some(oauth.auth_url.clone(), |col, url| {
                    let url_copy = url.clone();
                    let url_open = url.clone();
                    col.child(
                        div()
                            .mt(px(4.))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.))
                            .child(
                                div()
                                    .flex_1()
                                    .text_xs()
                                    .text_color(palette.text_primary)
                                    .truncate()
                                    .child(url),
                            )
                            .when(is_copy_code_mode, |row| {
                                row.child(render_button(
                                    "oauth-open-url",
                                    "Open in Browser",
                                    ButtonVariant::Primary,
                                    false,
                                    palette,
                                    move |window, cx| {
                                        let target_url = url_open.clone();
                                        view_ent_open.update(cx, |v, cx| {
                                            let bridge = v.engine.clone();
                                            v.spawn_engine(
                                                window,
                                                cx,
                                                async move {
                                                    bridge.open_external_url(&target_url).await
                                                },
                                                |this, res, _, _| match res {
                                                    Ok(()) => this.set_status(
                                                        "Opened Dropbox in browser — copy the code shown and paste it here",
                                                        false,
                                                    ),
                                                    Err(e) => this.set_status(
                                                        format!("Failed to open browser: {e}"),
                                                        true,
                                                    ),
                                                },
                                            );
                                        });
                                    },
                                ))
                            })
                            .child(render_button(
                                "oauth-copy-url",
                                "Copy URL",
                                ButtonVariant::Secondary,
                                false,
                                palette,
                                move |_, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        url_copy.clone(),
                                    ));
                                    view_ent_copy.update(cx, |v, cx| {
                                        v.set_status("Copied OAuth2 authorization URL", false);
                                        cx.notify();
                                    });
                                },
                            )),
                    )
                }),
        )
        .child(render_field_row(
            if is_copy_code_mode {
                "Authorization Code"
            } else {
                "Code or Callback URL"
            },
            palette,
            view.inputs.oauth_auth_code.clone(),
        ))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .when(!is_copy_code_mode, |row| {
                    row.child(render_button(
                        "oauth-loopback-btn",
                        "Authorize in Browser",
                        ButtonVariant::Primary,
                        oauth.completed,
                        palette,
                        move |window, cx| {
                            view_ent_loopback.update(cx, |v, cx| {
                                if let Some(prev) = v.oauth_cancel_token.take() {
                                    prev.cancel();
                                }
                                let cancel = v
                                    .state
                                    .active_window()
                                    .dual_pane
                                    .active_tab()
                                    .new_child_cancel();
                                v.oauth_cancel_token = Some(cancel.clone());
                                v.state.oauth_sheet.in_progress = true;
                                v.state.oauth_sheet.error = None;
                                let protocol = v.state.connect_sheet.protocol;
                                let mut fields = v.state.connect_sheet.form_fields.clone();
                                let mut sheet = v.state.oauth_sheet.clone();
                                let bridge = v.engine.clone();
                                v.spawn_engine(
                                    window,
                                    cx,
                                    async move {
                                        let res = bridge
                                            .authorize_oauth_loopback(
                                                protocol,
                                                &mut fields,
                                                &mut sheet,
                                                &cancel,
                                            )
                                            .await;
                                        (res, fields, sheet)
                                    },
                                    |this, (res, fields, sheet), window, cx| {
                                        this.finish_oauth_flow(
                                            fields,
                                            sheet,
                                            res,
                                            "OAuth2 authorization completed",
                                            window,
                                            cx,
                                        );
                                    },
                                );
                            });
                        },
                    ))
                })
                .child(render_button(
                    "oauth-exchange-btn",
                    "Complete / Exchange Code",
                    if is_copy_code_mode {
                        ButtonVariant::Primary
                    } else {
                        ButtonVariant::Secondary
                    },
                    oauth.completed,
                    palette,
                    move |window, cx| {
                        view_ent_exchange.update(cx, |v, cx| {
                            let cancel = v.oauth_cancel_token.clone().unwrap_or_else(|| {
                                v.state
                                    .active_window()
                                    .dual_pane
                                    .active_tab()
                                    .new_child_cancel()
                            });
                            v.oauth_cancel_token = Some(cancel.clone());
                            v.state.oauth_sheet.in_progress = true;
                            v.state.oauth_sheet.error = None;
                            let mut fields = v.state.connect_sheet.form_fields.clone();
                            let mut sheet = v.state.oauth_sheet.clone();
                            let bridge = v.engine.clone();
                            v.spawn_engine(
                                window,
                                cx,
                                async move {
                                    let res = bridge
                                        .complete_oauth_sheet_exchange(
                                            &mut fields,
                                            &mut sheet,
                                            &cancel,
                                        )
                                        .await;
                                    (res, fields, sheet)
                                },
                                |this, (res, fields, sheet), window, cx| {
                                    this.finish_oauth_flow(
                                        fields,
                                        sheet,
                                        res,
                                        "OAuth2 token exchange succeeded",
                                        window,
                                        cx,
                                    );
                                },
                            );
                        });
                    },
                )),
        )
        .when_some(oauth.error, |col, err| {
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

    let back_label = if view.oauth_return_sheet == ActiveSheet::FavoritesEditor {
        "Back to Favorite"
    } else {
        "Back to Connect"
    };
    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "oauth-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| {
                    if let Some(tok) = v.oauth_cancel_token.take() {
                        tok.cancel();
                    }
                    v.state.oauth_sheet.clear_secrets();
                    v.state.oauth_sheet.in_progress = false;
                    v.state.oauth_sheet.completed = false;
                    v.focus_handle.focus(window, cx);
                    v.sync_inputs_from_state(window, cx);
                    let ret = v.oauth_return_sheet;
                    v.open_sheet(ret, window, cx);
                });
            },
        ))
        .child(render_button(
            "oauth-finish",
            back_label,
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_back.update(cx, |v, cx| {
                    v.state.oauth_sheet.in_progress = false;
                    let ret = v.oauth_return_sheet;
                    v.open_sheet(ret, window, cx);
                });
            },
        ));

    render_modal_overlay(
        "oauth-status-modal",
        "OAuth 2.0 Authorization",
        520.0,
        460.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| {
                view_ent.update(cx, |v, cx| {
                    v.state.oauth_sheet.in_progress = false;
                    let ret = v.oauth_return_sheet;
                    v.open_sheet(ret, window, cx);
                })
            }
        },
        body,
        footer,
    )
}
