use crate::state::{ActiveSheet, PaneEndpointKind, SelectedPane};
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, build_hover_tooltip, render_badge, render_button, render_icon_button,
};
use gpui::{AnyElement, App, Context, SharedString, Window, div, prelude::*, px};
use rusmit_favorites::{BonjourServiceRecord, PlaceBookmark};
use rusmit_protocols::ProtocolKind;
use rusmit_vfs::VfsPath;
use std::path::PathBuf;

pub fn render_places_bar(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let places_model = view.state.active_window().dual_pane.places.clone();
    if places_model.collapsed {
        return div().into_any_element();
    }

    let fav_expanded = places_model.section_favorites_expanded;
    let bonjour_expanded = places_model.section_bonjour_expanded;
    let places_expanded = places_model.section_places_expanded;

    div()
        .id("places-sidebar")
        .w(px(215.))
        .h_full()
        .min_h_0()
        .flex_none()
        .bg(palette.sidebar_bg)
        .border_r_1()
        .border_color(palette.border)
        .flex()
        .flex_col()
        .overflow_y_scroll()
        .p(px(8.))
        .gap(px(10.))
        // Section: Local Places
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(render_section_header(
                    "places-sec-local",
                    "LOCAL PLACES",
                    places_expanded,
                    palette,
                    cx.listener(|v, _, _, cx| {
                        let p = &mut v.state.active_window_mut().dual_pane.places;
                        p.section_places_expanded = !p.section_places_expanded;
                        cx.notify();
                    }),
                    Some(render_icon_button(
                        "places-add-current",
                        IconKind::Plus,
                        false,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |window, cx| {
                                view_ent.update(cx, |v, cx| {
                                    v.bookmark_active_local_folder(window, cx);
                                });
                            }
                        },
                    )),
                ))
                .when(places_expanded, |col| {
                    col.when(places_model.local_places.is_empty(), |d| {
                        d.child(
                            div()
                                .px(px(8.))
                                .py(px(4.))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No local places pinned"),
                        )
                    })
                    .children(
                        places_model
                            .local_places
                            .iter()
                            .enumerate()
                            .map(|(ix, place)| {
                                let place_path = place.local_path.clone();
                                let place_id = place.id;
                                let place_name = place.label.clone();
                                let tip_name: SharedString = place_name.clone().into();
                                let tip_path: SharedString = place_path.clone().into();
                                div()
                                    .id(("place-local", ix))
                                    .px(px(8.))
                                    .py(px(5.))
                                    .rounded(px(5.))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.))
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(palette.accent_soft))
                                    .tooltip(move |_, cx| {
                                        build_hover_tooltip(
                                            tip_name.clone(),
                                            Some(tip_path.clone()),
                                            palette,
                                            cx,
                                        )
                                    })
                                    .on_click(cx.listener(move |v, _, window, cx| {
                                        v.navigate_pane_local_path(
                                            SelectedPane::Left,
                                            PathBuf::from(&place_path),
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.))
                                            .overflow_hidden()
                                            .child(render_icon(
                                                IconKind::Folder,
                                                13.0,
                                                palette.folder_tint,
                                            ))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .text_color(palette.text_primary)
                                                    .truncate()
                                                    .child(place_name),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id(("place-del", ix))
                                            .w(px(14.))
                                            .h(px(14.))
                                            .flex_none()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .rounded(px(3.))
                                            .hover(move |s| s.bg(palette.danger_soft))
                                            .on_click(cx.listener(move |v, _, window, cx| {
                                                cx.stop_propagation();
                                                v.delete_place_bookmark(place_id, window, cx);
                                            }))
                                            .child(render_icon(
                                                IconKind::Close,
                                                9.0,
                                                palette.text_muted,
                                            )),
                                    )
                            }),
                    )
                }),
        )
        // Section: Favorites / Remote Places
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(render_section_header(
                    "places-sec-favs",
                    "FAVORITES",
                    fav_expanded,
                    palette,
                    cx.listener(|v, _, _, cx| {
                        let p = &mut v.state.active_window_mut().dual_pane.places;
                        p.section_favorites_expanded = !p.section_favorites_expanded;
                        cx.notify();
                    }),
                    Some(render_icon_button(
                        "places-manage-favs",
                        IconKind::Edit,
                        false,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |window, cx| {
                                view_ent.update(cx, |v, cx| {
                                    v.open_sheet(ActiveSheet::Servers, window, cx);
                                });
                            }
                        },
                    )),
                ))
                .when(fav_expanded, |col| {
                    col.when(places_model.remote_favorites.is_empty(), |d| {
                        d.child(
                            div()
                                .px(px(8.))
                                .py(px(4.))
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child("No saved favorites"),
                        )
                    })
                    .children(
                        places_model
                            .remote_favorites
                            .iter()
                            .enumerate()
                            .map(|(ix, fav)| {
                                let fav_clone = fav.clone();
                                let is_oauth = crate::state::is_oauth_cloud_protocol(fav.protocol);
                                let is_b2 = crate::state::is_b2_protocol(fav.protocol);
                                let b2_bucket = if is_b2 {
                                    crate::state::b2_bucket_from_path(fav.initial_path.as_deref())
                                } else {
                                    None
                                };
                                let subtitle = if is_oauth {
                                    "OAuth 2.0 Cloud".to_string()
                                } else if is_b2 {
                                    b2_bucket.clone().unwrap_or_else(|| fav.host.clone())
                                } else {
                                    fav.host.clone()
                                };
                                let tip_fav: SharedString = fav.name.clone().into();
                                let tip_host: SharedString = if is_oauth {
                                    format!("{} (OAuth 2.0)", fav.protocol.family().display_name())
                                        .into()
                                } else if is_b2 {
                                    format!(
                                        "Backblaze B2 ({})",
                                        b2_bucket.as_deref().unwrap_or(&fav.host)
                                    )
                                    .into()
                                } else {
                                    format!(
                                        "{} ({}:{})",
                                        fav.protocol.family().display_name(),
                                        fav.host,
                                        fav.port
                                    )
                                    .into()
                                };
                                div()
                                    .id(("place-fav", ix))
                                    .px(px(8.))
                                    .py(px(5.))
                                    .rounded(px(5.))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.))
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(palette.accent_soft))
                                    .tooltip(move |_, cx| {
                                        build_hover_tooltip(
                                            tip_fav.clone(),
                                            Some(tip_host.clone()),
                                            palette,
                                            cx,
                                        )
                                    })
                                    .on_click(cx.listener(
                                        move |v, ev: &gpui::ClickEvent, window, cx| {
                                            if ev.click_count() == 1 {
                                                v.connect_with_favorite(&fav_clone, window, cx);
                                            }
                                        },
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.))
                                            .overflow_hidden()
                                            .child(render_icon(
                                                IconKind::Server,
                                                13.0,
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
                                                            .text_color(palette.text_primary)
                                                            .truncate()
                                                            .child(fav.name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(palette.text_muted)
                                                            .truncate()
                                                            .child(subtitle),
                                                    ),
                                            ),
                                    )
                                    .child(render_badge(
                                        fav.protocol.family().display_name(),
                                        palette.badge_bg,
                                        palette.text_secondary,
                                    ))
                            }),
                    )
                }),
        )
        // Section: Bonjour Discovered Servers
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(render_section_header(
                    "places-sec-bonjour",
                    "BONJOUR",
                    bonjour_expanded,
                    palette,
                    cx.listener(|v, _, _, cx| {
                        let p = &mut v.state.active_window_mut().dual_pane.places;
                        p.section_bonjour_expanded = !p.section_bonjour_expanded;
                        cx.notify();
                    }),
                    Some(render_icon_button(
                        "places-refresh-bonjour",
                        IconKind::Refresh,
                        false,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |window, cx| {
                                view_ent.update(cx, |v, cx| {
                                    v.refresh_bonjour_servers(window, cx);
                                });
                            }
                        },
                    )),
                ))
                .when(bonjour_expanded, |col| {
                    col.when(places_model.bonjour_servers.is_empty(), |d| {
                        d.child(
                            div()
                                .px(px(8.))
                                .py(px(4.))
                                .flex()
                                .flex_col()
                                .gap(px(4.))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child("No servers discovered"),
                                )
                                .child(render_button(
                                    "places-scan-bonjour",
                                    "Scan Network",
                                    ButtonVariant::Secondary,
                                    false,
                                    palette,
                                    {
                                        let view_ent = cx.entity();
                                        move |window, cx| {
                                            view_ent.update(cx, |v, cx| {
                                                v.refresh_bonjour_servers(window, cx);
                                            });
                                        }
                                    },
                                )),
                        )
                    })
                    .children(
                        places_model
                            .bonjour_servers
                            .iter()
                            .enumerate()
                            .map(|(ix, svc)| {
                                let svc_clone = svc.clone();
                                let proto_badge = bonjour_protocol_label(svc);
                                div()
                                    .id(("place-bonjour", ix))
                                    .px(px(8.))
                                    .py(px(5.))
                                    .rounded(px(5.))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.))
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(palette.accent_soft))
                                    .on_click(cx.listener(move |v, _, window, cx| {
                                        v.connect_with_bonjour(&svc_clone, window, cx);
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.))
                                            .overflow_hidden()
                                            .child(render_icon(
                                                IconKind::Cloud,
                                                13.0,
                                                palette.accent,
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
                                                            .text_color(palette.text_primary)
                                                            .truncate()
                                                            .child(svc.instance_name.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(palette.text_muted)
                                                            .truncate()
                                                            .child(format!(
                                                                "{}:{}",
                                                                svc.host, svc.port
                                                            )),
                                                    ),
                                            ),
                                    )
                                    .child(render_badge(
                                        proto_badge,
                                        palette.accent_soft,
                                        palette.accent,
                                    ))
                            }),
                    )
                }),
        )
        // Recent History
        .when(!places_model.recent_history.is_empty(), |col| {
            col.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(3.))
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(palette.text_muted)
                            .child("RECENT"),
                    )
                    .children(places_model.recent_history.iter().take(6).enumerate().map(
                        |(ix, hist)| {
                            let host = hist.host.clone();
                            let proto = hist.protocol;
                            div()
                                .id(("place-hist", ix))
                                .px(px(8.))
                                .py(px(4.))
                                .rounded(px(5.))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.))
                                .cursor_pointer()
                                .hover(move |s| s.bg(palette.accent_soft))
                                .on_click(cx.listener(move |v, _, window, cx| {
                                    v.state.connect_sheet.set_protocol(proto);
                                    v.state.connect_sheet.host = host.clone();
                                    v.open_sheet(ActiveSheet::Connect, window, cx);
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .truncate()
                                        .child(hist.host.clone()),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child(hist.protocol.family().display_name()),
                                )
                        },
                    )),
            )
        })
        .into_any_element()
}

fn render_section_header(
    id: &'static str,
    title: &'static str,
    expanded: bool,
    palette: ThemePalette,
    on_toggle: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
    trailing: Option<AnyElement>,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .px(px(4.))
        .child(
            div()
                .id(id)
                .flex()
                .items_center()
                .gap(px(4.))
                .cursor_pointer()
                .on_click(on_toggle)
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child(if expanded { "▾" } else { "▸" }),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_muted)
                        .child(title),
                ),
        )
        .when_some(trailing, |d, t| d.child(t))
        .into_any_element()
}

pub fn infer_bonjour_protocol(svc: &BonjourServiceRecord) -> ProtocolKind {
    let lower = svc.service_type.to_ascii_lowercase();
    if lower.contains("sftp") || lower.contains("ssh") {
        ProtocolKind::Sftp
    } else if lower.contains("webdav") || lower.contains("http") {
        if lower.contains("https") {
            ProtocolKind::WebDavHttps
        } else {
            ProtocolKind::WebDav
        }
    } else if lower.contains("ftp") {
        ProtocolKind::Ftp
    } else {
        ProtocolKind::Sftp
    }
}

fn bonjour_protocol_label(svc: &BonjourServiceRecord) -> &'static str {
    infer_bonjour_protocol(svc).family().display_name()
}

impl RootWindowView {
    pub fn bookmark_active_local_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pane = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .focused_pane();
        let path_str = match &pane.endpoint {
            PaneEndpointKind::Local { .. } => pane.current_path.as_str().to_string(),
            PaneEndpointKind::Remote { .. } => {
                let left = &self.state.active_window().dual_pane.active_tab().left_pane;
                left.current_path.as_str().to_string()
            }
        };
        let label = VfsPath::parse(&path_str)
            .ok()
            .and_then(|p| p.file_name().map(ToOwned::to_owned))
            .unwrap_or_else(|| "Folder".to_string());
        if let Ok(bookmark) = PlaceBookmark::new(label, path_str) {
            let bridge = self.engine.clone();
            self.spawn_engine(
                window,
                cx,
                async move {
                    bridge.save_place(bookmark).await?;
                    bridge.load_favorites_snapshot().await
                },
                |this, res, _, _| match res {
                    Ok(snap) => {
                        this.state.active_window_mut().dual_pane.places.local_places = snap.places;
                        this.set_status("Pinned folder to Places", false);
                    }
                    Err(e) => this.set_status(format!("Failed to pin folder: {e}"), true),
                },
            );
        }
    }

    pub fn delete_place_bookmark(
        &mut self,
        id: uuid::Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                bridge.delete_place(id).await?;
                bridge.load_favorites_snapshot().await
            },
            |this, res, _, _| match res {
                Ok(snap) => {
                    this.state.active_window_mut().dual_pane.places.local_places = snap.places;
                }
                Err(e) => this.set_status(format!("Failed to remove place: {e}"), true),
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;

    #[test]
    fn infer_bonjour_protocol_and_label_matrix() {
        let cases = [
            ("_sftp-ssh._tcp.local.", ProtocolKind::Sftp, "SFTP"),
            ("_ssh._tcp.local.", ProtocolKind::Sftp, "SFTP"),
            ("_ftp._tcp.local.", ProtocolKind::Ftp, "FTP / FTPS"),
            ("_FTP._TCP.LOCAL.", ProtocolKind::Ftp, "FTP / FTPS"),
            ("_webdav._tcp.local.", ProtocolKind::WebDav, "WebDAV"),
            ("_http._tcp.local.", ProtocolKind::WebDav, "WebDAV"),
            ("_https._tcp.local.", ProtocolKind::WebDavHttps, "WebDAV"),
            (
                "_webdavs._https._tcp.local.",
                ProtocolKind::WebDavHttps,
                "WebDAV",
            ),
            ("_unknown._tcp.local.", ProtocolKind::Sftp, "SFTP"),
        ];
        let actual: Vec<(ProtocolKind, &str)> = cases
            .iter()
            .map(|(stype, _, _)| {
                let rec = BonjourServiceRecord {
                    instance_name: "TestBox".to_string(),
                    service_type: (*stype).to_string(),
                    host: "box.local".to_string(),
                    port: 22,
                };
                (infer_bonjour_protocol(&rec), bonjour_protocol_label(&rec))
            })
            .collect();
        let expected: Vec<(ProtocolKind, &str)> =
            cases.iter().map(|(_, p, lbl)| (*p, *lbl)).collect();
        assert_eq!(actual, expected);
    }
}
