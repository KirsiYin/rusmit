use crate::state::PaneEndpointKind;
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, render_badge, render_button, render_checkbox, render_field_row_compact,
    render_modal_overlay,
};
use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use rusmit_vfs::{ChecksumAlgorithm, NodeKind, VfsNode, VfsPath};
use std::path::PathBuf;

pub fn render_inspector_drawer(
    view: &mut RootWindowView,
    palette: ThemePalette,
    window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    if !view
        .state
        .active_window()
        .dual_pane
        .active_tab()
        .inspector_open
    {
        return div().into_any_element();
    }
    let view_ent_close = cx.entity();
    div()
        .id("inspector-drawer")
        .w(px(300.))
        .h_full()
        .flex_none()
        .bg(palette.sidebar_bg)
        .border_l_1()
        .border_color(palette.border)
        .flex()
        .flex_col()
        .child(
            div()
                .h(px(34.))
                .px(px(10.))
                .bg(palette.toolbar_bg)
                .border_b_1()
                .border_color(palette.border_subtle)
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_primary)
                        .child("Inspector"),
                )
                .child(render_button(
                    "insp-close-btn",
                    "Hide",
                    ButtonVariant::Ghost,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_close.update(cx, |v, cx| {
                            v.state
                                .active_window_mut()
                                .dual_pane
                                .active_tab_mut()
                                .inspector_open = false;
                            cx.notify();
                        });
                    },
                )),
        )
        .child(
            div()
                .id("insp-scroll")
                .w_full()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .overflow_y_scroll()
                .p(px(10.))
                .child(render_get_info_body(view, palette, window, cx)),
        )
        .into_any_element()
}

pub fn render_get_info_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let view_ent_close = cx.entity();
    let view_ent_apply = cx.entity();

    let body = render_get_info_body(view, palette, window, cx);
    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "gi-close",
            "Close",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "gi-apply",
            "Apply Permissions",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_apply.update(cx, |v, cx| v.apply_get_info_permissions(window, cx));
            },
        ));

    render_modal_overlay(
        "get-info-modal",
        format!("Get Info — {}", view.state.get_info.node.name),
        520.0,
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

fn render_get_info_body(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let info = view.state.get_info.clone();
    let rwx = info.rwx_string();
    let view_ent_hash = cx.entity();
    let view_ent_add_hdr = cx.entity();

    div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        // Header preview card
        .child(
            div()
                .p(px(10.))
                .rounded(px(6.))
                .bg(palette.surface_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .items_center()
                .gap(px(10.))
                .child(render_icon(
                    if info.node.kind.is_folder_like() {
                        IconKind::Folder
                    } else {
                        IconKind::File
                    },
                    32.0,
                    if info.node.kind.is_folder_like() {
                        palette.folder_tint
                    } else {
                        palette.file_tint
                    },
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .overflow_hidden()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(info.node.name.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .truncate()
                                .child(info.node.path.as_str().to_string()),
                        ),
                ),
        )
        // Metadata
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
                .child(format!("Kind: {:?}", info.node.kind))
                .child(format!("Size: {} bytes", info.node.size_bytes))
                .child(format!("MIME Type: {}", info.mime_type))
                .child(format!(
                    "Modified: {}",
                    info.node
                        .modified_at
                        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                        .unwrap_or_else(|| "Unknown".to_string())
                ))
                .child(
                    div()
                        .mt(px(4.))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(format!(
                                    "SHA-256: {}",
                                    info.checksum_sha256.as_deref().unwrap_or("Not computed")
                                )),
                        )
                        .when(info.node.kind == NodeKind::File, |d| {
                            d.child(render_button(
                                "gi-hash-btn",
                                "Compute SHA-256",
                                ButtonVariant::Secondary,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent_hash.update(cx, |v, cx| {
                                        v.compute_get_info_sha256(window, cx);
                                    });
                                },
                            ))
                        }),
                ),
        )
        // Unix Permissions Matrix (PCUnixPermissionsViewController parity)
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
                                .child("UNIX PERMISSIONS"),
                        )
                        .child(render_badge(rwx, palette.accent_soft, palette.accent)),
                )
                .children(
                    [
                        ("Owner", 0o400u32, 0o200u32, 0o100u32),
                        ("Group", 0o040u32, 0o020u32, 0o010u32),
                        ("Others", 0o004u32, 0o002u32, 0o001u32),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(row_ix, (who, r_bit, w_bit, x_bit))| {
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .w(px(64.))
                                    .text_xs()
                                    .text_color(palette.text_primary)
                                    .child(who),
                            )
                            .child(render_checkbox(
                                ("perm-r", row_ix),
                                "Read",
                                info.has_bit(r_bit),
                                palette,
                                {
                                    let view_ent = cx.entity();
                                    move |_, cx| {
                                        view_ent.update(cx, |v, cx| {
                                            v.toggle_get_info_bit(r_bit, cx);
                                        });
                                    }
                                },
                            ))
                            .child(render_checkbox(
                                ("perm-w", row_ix),
                                "Write",
                                info.has_bit(w_bit),
                                palette,
                                {
                                    let view_ent = cx.entity();
                                    move |_, cx| {
                                        view_ent.update(cx, |v, cx| {
                                            v.toggle_get_info_bit(w_bit, cx);
                                        });
                                    }
                                },
                            ))
                            .child(render_checkbox(
                                ("perm-x", row_ix),
                                "Exec",
                                info.has_bit(x_bit),
                                palette,
                                {
                                    let view_ent = cx.entity();
                                    move |_, cx| {
                                        view_ent.update(cx, |v, cx| {
                                            v.toggle_get_info_bit(x_bit, cx);
                                        });
                                    }
                                },
                            ))
                    }),
                )
                .child(render_field_row_compact(
                    "Octal Mode",
                    palette,
                    view.inputs.gi_octal.clone(),
                ))
                .when(info.node.kind.is_folder_like(), |d| {
                    d.child(render_checkbox(
                        "gi-recursive",
                        "Apply permissions recursively",
                        info.apply_recursively,
                        palette,
                        {
                            let view_ent = cx.entity();
                            move |_, cx| {
                                view_ent.update(cx, |v, cx| {
                                    v.state.get_info.apply_recursively =
                                        !v.state.get_info.apply_recursively;
                                    cx.notify();
                                });
                            }
                        },
                    ))
                }),
        )
        // S3 ACL & Custom Cloud Headers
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
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_secondary)
                        .child("CLOUD ACL & CUSTOM HEADERS"),
                )
                .child(render_field_row_compact(
                    "S3 ACL",
                    palette,
                    view.inputs.gi_s3_acl.clone(),
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(format!("{} custom header(s)", info.custom_headers.len())),
                        )
                        .child(render_button(
                            "gi-add-hdr",
                            "+ Add Cache-Control",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            move |_, cx| {
                                view_ent_add_hdr.update(cx, |v, cx| {
                                    v.state.get_info.custom_headers.push((
                                        "Cache-Control".to_string(),
                                        "max-age=3600".to_string(),
                                    ));
                                    cx.notify();
                                });
                            },
                        )),
                )
                .children(
                    info.custom_headers
                        .iter()
                        .enumerate()
                        .map(|(ix, (k, val))| {
                            div()
                                .id(("gi-hdr", ix))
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
                                        .id(("gi-hdr-rm", ix))
                                        .text_color(palette.danger)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |v, _, _, cx| {
                                            v.state.get_info.custom_headers.remove(ix);
                                            cx.notify();
                                        }))
                                        .child("Remove"),
                                )
                        }),
                ),
        )
        .when_some(info.error, |col, err| {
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

pub(crate) fn resolve_inspected_node<'a>(
    nodes: &'a [VfsNode],
    selected_paths: &[VfsPath],
) -> Option<&'a VfsNode> {
    selected_paths
        .first()
        .and_then(|p| nodes.iter().find(|n| &n.path == p))
        .or_else(|| nodes.first())
}

impl RootWindowView {
    pub fn toggle_get_info_bit(&mut self, bit: u32, cx: &mut Context<Self>) {
        self.state.get_info.toggle_perm_bit(bit);
        let octal = self.state.get_info.octal_input.clone();
        self.inputs.gi_octal.update(cx, |inp, cx| {
            inp.set_text(octal, cx);
        });
        cx.notify();
    }

    pub fn prepare_get_info_from_selection(&mut self, cx: &mut Context<Self>) {
        let pane = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .focused_pane();
        let node = resolve_inspected_node(&pane.nodes, &pane.selected_paths).cloned();
        if let Some(n) = node {
            let mime =
                crate::AppEngineBridge::detect_mime_for_path(std::path::Path::new(n.path.as_str()));
            self.state.get_info = crate::state::GetInfoModel::from_node(n, mime);
            let octal = self.state.get_info.octal_input.clone();
            let acl = self.state.get_info.s3_acl.clone();
            self.inputs
                .gi_octal
                .update(cx, |inp, cx| inp.set_text(octal, cx));
            self.inputs
                .gi_s3_acl
                .update(cx, |inp, cx| inp.set_text(acl, cx));
        }
    }

    pub fn compute_get_info_sha256(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let path_str = self.state.get_info.node.path.as_str().to_string();
        let pane_ep = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .focused_pane()
            .endpoint
            .clone();
        if !matches!(pane_ep, PaneEndpointKind::Local { .. }) {
            self.state.get_info.error =
                Some("SHA-256 computation is only available for local files".to_string());
            cx.notify();
            return;
        }
        let cancel = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .new_child_cancel();
        let bridge = self.engine.clone();
        self.spawn_engine(
            window,
            cx,
            async move {
                bridge
                    .hash_local_file(&PathBuf::from(path_str), ChecksumAlgorithm::Sha256, &cancel)
                    .await
            },
            |this, res, _, _| match res {
                Ok(hex) => {
                    this.state.get_info.checksum_sha256 = Some(hex);
                    this.state.get_info.error = None;
                }
                Err(e) => {
                    this.state.get_info.error = Some(e.to_string());
                }
            },
        );
    }

    pub fn apply_get_info_permissions(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let ep = tab.pane(which).endpoint.clone();
        let cancel = tab.new_child_cancel();
        let mut perms = self.state.get_info.permissions.clone();
        perms.s3_acl = Some(self.state.get_info.s3_acl.clone());
        let target = self.state.get_info.node.path.clone();
        let recursive = self.state.get_info.apply_recursively;
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match ep {
                    PaneEndpointKind::Local { .. } => {
                        let p = PathBuf::from(target.as_str());
                        bridge.chmod_local(&[p], &perms, recursive, &cancel).await
                    }
                    PaneEndpointKind::Remote { .. } => {
                        bridge.remote_chmod(tab_id, &target, &perms, &cancel).await
                    }
                }
            },
            move |this, res, window, cx| match res {
                Ok(()) => {
                    this.state.get_info.error = None;
                    this.refresh_pane(which, window, cx);
                    this.set_status("Updated permissions", false);
                }
                Err(e) => {
                    this.state.get_info.error = Some(e.to_string());
                }
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;

    #[test]
    fn resolve_inspected_node_prefers_selection_with_first_fallback() {
        assert_eq!(resolve_inspected_node(&[], &[]), None);

        let p_a = VfsPath::parse("/a.txt").expect("a");
        let p_b = VfsPath::parse("/b.rs").expect("b");
        let p_stale = VfsPath::parse("/stale.md").expect("stale");
        let nodes = vec![
            VfsNode::new("a.txt", p_a.clone(), NodeKind::File, 10),
            VfsNode::new("b.rs", p_b.clone(), NodeKind::File, 20),
        ];

        assert_eq!(
            resolve_inspected_node(&nodes, &[p_b]).map(|n| n.name.as_str()),
            Some("b.rs")
        );
        assert_eq!(
            resolve_inspected_node(&nodes, &[]).map(|n| n.name.as_str()),
            Some("a.txt")
        );
        assert_eq!(
            resolve_inspected_node(&nodes, &[p_stale]).map(|n| n.name.as_str()),
            Some("a.txt")
        );
    }
}
