use crate::state::{
    ActiveSheet, DragDropEndpoint, DragDropPayload, FileViewMode, PaneEndpointKind, PaneState,
    SelectedPane, SortColumn, SortDirection,
};
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, build_hover_tooltip, render_badge, render_button, render_icon_button,
};
use gpui::{
    AnyElement, ClickEvent, Context, CursorStyle, MouseButton, MouseDownEvent, Pixels, Point,
    SharedString, Window, canvas, div, prelude::*, px, relative, uniform_list,
};
use rusmit_vfs::{ConflictMode, NodeKind, VfsNode, VfsPath};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Clone)]
pub struct PaneDragInfo {
    pub source_pane: SelectedPane,
    pub payload: DragDropPayload,
    pub label: String,
    pub position: Point<Pixels>,
}

impl Render for PaneDragInfo {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        div()
            .pl(self.position.x + px(8.))
            .pt(self.position.y + px(8.))
            .child(
                div()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(6.))
                    .bg(gpui::rgba(0x0a66ffe6))
                    .text_xs()
                    .text_color(gpui::white())
                    .shadow_md()
                    .child(self.label.clone()),
            )
    }
}

pub fn render_dual_pane_workspace(
    view: &mut RootWindowView,
    palette: ThemePalette,
    window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let tab = view.state.active_window().dual_pane.active_tab();
    let split = tab.split_mode;
    let split_ratio = tab
        .split_ratio
        .clamp(crate::state::MIN_SPLIT_RATIO, crate::state::MAX_SPLIT_RATIO);
    let active_pane = tab.active_pane;
    let is_resizing = view.resizing_dual_pane;

    if split {
        let bounds_slot = Rc::clone(&view.dual_pane_bounds);
        let bounds_probe = canvas(
            move |bounds, _, _| {
                bounds_slot.set(Some(bounds));
            },
            |_, _, _, _| {},
        )
        .size_full()
        .absolute()
        .inset_0();

        let mut splitter = div()
            .id("dual-pane-splitter")
            .w(px(7.))
            .h_full()
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .bg(if is_resizing {
                palette.accent_soft
            } else {
                palette.surface_alt_bg
            })
            .hover(move |s| s.bg(palette.accent_soft))
            .tooltip(move |_, cx| {
                build_hover_tooltip(
                    "Drag to resize panes • Double-click to reset 50/50",
                    None,
                    palette,
                    cx,
                )
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|v, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    if ev.click_count >= 2 {
                        v.resizing_dual_pane = false;
                        v.state
                            .active_window_mut()
                            .dual_pane
                            .active_tab_mut()
                            .reset_split_ratio();
                    } else {
                        v.resizing_dual_pane = true;
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(if is_resizing { 3. } else { 1. }))
                    .h_full()
                    .bg(if is_resizing {
                        palette.accent
                    } else {
                        palette.border
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .w(px(3.))
                            .h(px(28.))
                            .rounded(px(2.))
                            .bg(if is_resizing {
                                palette.accent
                            } else {
                                palette.text_muted.opacity(0.55)
                            }),
                    ),
            );
        splitter.style().mouse_cursor = Some(CursorStyle::ResizeLeftRight);

        div()
            .size_full()
            .relative()
            .flex()
            .flex_row()
            .bg(palette.surface_bg)
            .child(bounds_probe)
            .child(
                div()
                    .w(relative(split_ratio))
                    .min_w(px(160.))
                    .h_full()
                    .flex_none()
                    .overflow_hidden()
                    .child(render_single_pane(
                        view,
                        SelectedPane::Left,
                        active_pane == SelectedPane::Left,
                        palette,
                        window,
                        cx,
                    )),
            )
            .child(splitter)
            .child(
                div()
                    .flex_1()
                    .min_w(px(160.))
                    .h_full()
                    .overflow_hidden()
                    .child(render_single_pane(
                        view,
                        SelectedPane::Right,
                        active_pane == SelectedPane::Right,
                        palette,
                        window,
                        cx,
                    )),
            )
            .into_any_element()
    } else {
        div()
            .size_full()
            .overflow_hidden()
            .child(render_single_pane(
                view,
                active_pane,
                true,
                palette,
                window,
                cx,
            ))
            .into_any_element()
    }
}

fn render_single_pane(
    view: &mut RootWindowView,
    which: SelectedPane,
    is_focused: bool,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let pane = view
        .state
        .active_window()
        .dual_pane
        .active_tab()
        .pane(which)
        .clone();
    let visible_nodes: Vec<VfsNode> = pane.visible_nodes().into_iter().cloned().collect();
    let breadcrumbs = pane.breadcrumbs();
    let is_remote = pane.endpoint.is_remote();
    let is_connected_remote = matches!(
        &pane.endpoint,
        PaneEndpointKind::Remote { host, .. } if !host.is_empty()
    );
    let dest_endpoint_for_drop = match &pane.endpoint {
        PaneEndpointKind::Local { .. } => DragDropEndpoint::Local {
            root_dir: PathBuf::from(pane.current_path.as_str()),
        },
        PaneEndpointKind::Remote { protocol, host, .. } => DragDropEndpoint::Remote {
            protocol: *protocol,
            host: host.clone(),
            directory: pane.current_path.clone(),
        },
    };

    let pane_id_prefix = match which {
        SelectedPane::Left => "pane-left",
        SelectedPane::Right => "pane-right",
    };

    div()
        .id(pane_id_prefix)
        .size_full()
        .flex()
        .flex_col()
        .bg(palette.surface_bg)
        .border_2()
        .border_color(if is_focused {
            palette.accent.opacity(0.65)
        } else {
            gpui::transparent_black()
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |v, _: &MouseDownEvent, _, cx| {
                v.state.active_window_mut().dual_pane.focus_pane(which);
                cx.notify();
            }),
        )
        .on_drop(cx.listener(move |v, info: &PaneDragInfo, window, cx| {
            if info.source_pane == which {
                return;
            }
            v.handle_pane_drop(
                info.payload.clone(),
                dest_endpoint_for_drop.clone(),
                window,
                cx,
            );
        }))
        // Pane Header: Endpoint + Breadcrumbs + View Options trigger
        .child(
            div()
                .h(px(34.))
                .px(px(8.))
                .bg(if is_focused {
                    palette.toolbar_bg
                } else {
                    palette.surface_alt_bg
                })
                .border_b_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .overflow_hidden()
                        .child(render_badge(
                            pane.endpoint.label(),
                            if is_remote {
                                palette.accent_soft
                            } else {
                                palette.badge_bg
                            },
                            if is_remote {
                                palette.accent
                            } else {
                                palette.text_secondary
                            },
                        ))
                        .child(
                            div()
                                .id((pane_id_prefix, 100usize))
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(2.))
                                .overflow_x_scroll()
                                .children(breadcrumbs.into_iter().enumerate().map(|(b_ix, bc)| {
                                    let target_path = bc.path.clone();
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(2.))
                                        .when(b_ix > 0, |d| {
                                            d.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(palette.text_muted)
                                                    .child("›"),
                                            )
                                        })
                                        .child({
                                            let tip_label: SharedString = bc.label.clone().into();
                                            let tip_path: SharedString =
                                                bc.path.as_str().to_string().into();
                                            div()
                                                .id((pane_id_prefix, 200 + b_ix))
                                                .px(px(4.))
                                                .py(px(2.))
                                                .rounded(px(4.))
                                                .text_xs()
                                                .text_color(palette.text_primary)
                                                .cursor_pointer()
                                                .hover(move |s| s.bg(palette.accent_soft))
                                                .tooltip(move |_, cx| {
                                                    build_hover_tooltip(
                                                        tip_label.clone(),
                                                        Some(tip_path.clone()),
                                                        palette,
                                                        cx,
                                                    )
                                                })
                                                .on_click(cx.listener(move |v, _, window, cx| {
                                                    v.navigate_pane_to(
                                                        which,
                                                        target_path.clone(),
                                                        window,
                                                        cx,
                                                    );
                                                }))
                                                .child(bc.label)
                                        })
                                })),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(4.))
                        .when(is_remote && !is_connected_remote, |d| {
                            let view_ent = cx.entity();
                            d.child(render_button(
                                (pane_id_prefix, 300usize),
                                "Connect…",
                                ButtonVariant::Primary,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.open_sheet(ActiveSheet::Connect, window, cx);
                                    });
                                },
                            ))
                        })
                        .child(render_icon_button(
                            (pane_id_prefix, 301usize),
                            IconKind::Settings,
                            view.view_options_popover_open && is_focused,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.state.active_window_mut().dual_pane.focus_pane(which);
                                        v.view_options_popover_open = !v.view_options_popover_open;
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        // Quick Filter active indicator bar
        .when(pane.quick_filter.active, |col| {
            col.child(
                div()
                    .h(px(26.))
                    .px(px(10.))
                    .bg(palette.accent_soft)
                    .border_b_1()
                    .border_color(palette.border_subtle)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(palette.accent)
                            .truncate()
                            .child(format!("Filter: \"{}\"", pane.quick_filter.query)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(palette.text_secondary)
                            .child(format!("{} matching", visible_nodes.len())),
                    ),
            )
        })
        // Main File View Area (4 FileViewModes + NoAccessOverlay)
        .child(
            div()
                .relative()
                .flex_1()
                .min_h_0()
                .w_full()
                .overflow_hidden()
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                        v.state.active_window_mut().dual_pane.focus_pane(which);
                        v.open_pane_context_menu(which, ev.position, cx);
                    }),
                )
                .child(if is_remote && !is_connected_remote {
                    render_disconnected_remote_empty(which, palette, cx)
                } else {
                    let conflict_mode = view.state.preferences.default_conflict_mode;
                    match pane.view_mode {
                        FileViewMode::Icon => render_icon_view(
                            which,
                            &pane,
                            &visible_nodes,
                            conflict_mode,
                            palette,
                            cx,
                        ),
                        FileViewMode::Outline => render_outline_view(
                            which,
                            &pane,
                            &visible_nodes,
                            conflict_mode,
                            palette,
                            cx,
                        ),
                        FileViewMode::Column => render_column_view(
                            which,
                            &pane,
                            &visible_nodes,
                            conflict_mode,
                            palette,
                            cx,
                        ),
                        FileViewMode::Gallery => render_gallery_view(
                            which,
                            &pane,
                            &visible_nodes,
                            conflict_mode,
                            palette,
                            cx,
                        ),
                    }
                })
                .when(pane.no_access.blocked, |area| {
                    area.child(render_no_access_overlay(which, &pane, palette, cx))
                }),
        )
        // Inline Error Banner (when not full NoAccess)
        .when_some(
            pane.inline_error
                .as_ref()
                .filter(|_| !pane.no_access.blocked),
            |col, err| {
                col.child(
                    div()
                        .px(px(10.))
                        .py(px(5.))
                        .bg(palette.danger_soft)
                        .border_t_1()
                        .border_color(palette.danger.opacity(0.3))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(palette.danger)
                                .truncate()
                                .child(err.clone()),
                        )
                        .child(
                            div()
                                .id((pane_id_prefix, 400usize))
                                .flex_none()
                                .text_xs()
                                .text_color(palette.danger)
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state
                                        .active_window_mut()
                                        .dual_pane
                                        .active_tab_mut()
                                        .pane_mut(which)
                                        .inline_error = None;
                                    cx.notify();
                                }))
                                .child("Dismiss"),
                        ),
                )
            },
        )
        // Bottom Status & Item-Count Bar
        .child(
            div()
                .h(px(24.))
                .px(px(10.))
                .bg(palette.toolbar_bg)
                .border_t_1()
                .border_color(palette.border_subtle)
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(if pane.loading {
                            "Loading…".to_string()
                        } else {
                            pane.status_summary.clone()
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child(format!("{} view", pane.view_mode.label())),
                ),
        )
        .into_any_element()
}

fn render_disconnected_remote_empty(
    _which: SelectedPane,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let view_ent = cx.entity();
    let view_ent2 = cx.entity();
    div()
        .size_full()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(10.))
        .p(px(24.))
        .child(render_icon(IconKind::Server, 42.0, palette.text_muted))
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child("Remote Pane Not Connected"),
        )
        .child(
            div().text_xs().text_color(palette.text_secondary).child(
                "Connect to SFTP, FTP/FTPS, S3, B2, Azure, Swift, WebDAV, or Cloud Storage.",
            ),
        )
        .child(
            div()
                .flex()
                .gap(px(8.))
                .child(render_button(
                    "empty-connect-btn",
                    "Connect to Server…",
                    ButtonVariant::Primary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent.update(cx, |v, cx| v.open_sheet(ActiveSheet::Connect, window, cx));
                    },
                ))
                .child(render_button(
                    "empty-servers-btn",
                    "Browse Favorites",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent2
                            .update(cx, |v, cx| v.open_sheet(ActiveSheet::Servers, window, cx));
                    },
                )),
        )
        .into_any_element()
}

fn render_no_access_overlay(
    which: SelectedPane,
    pane: &PaneState,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let view_ent_retry = cx.entity();
    let view_ent_up = cx.entity();
    div()
        .id(("no-access-overlay", which as usize))
        .absolute()
        .inset_0()
        .bg(palette.surface_bg.opacity(0.95))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(10.))
        .p(px(24.))
        .child(render_icon(IconKind::Lock, 40.0, palette.warning))
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child(pane.no_access.title.clone()),
        )
        .child(
            div()
                .max_w(px(360.))
                .text_center()
                .text_xs()
                .text_color(palette.text_secondary)
                .child(pane.no_access.detail.clone()),
        )
        .child(
            div()
                .flex()
                .gap(px(8.))
                .when(pane.no_access.can_retry, |d| {
                    let is_remote = matches!(
                        &pane.endpoint,
                        PaneEndpointKind::Remote { host, .. } if !host.is_empty()
                    );
                    let label = if is_remote { "Reconnect" } else { "Retry" };
                    d.child(render_button(
                        ("no-access-retry", which as usize),
                        label,
                        ButtonVariant::Primary,
                        false,
                        palette,
                        move |window, cx| {
                            view_ent_retry.update(cx, |v, cx| {
                                if is_remote {
                                    v.reconnect_remote_pane(which, window, cx);
                                } else {
                                    v.refresh_pane(which, window, cx);
                                }
                            });
                        },
                    ))
                })
                .child(render_button(
                    ("no-access-up", which as usize),
                    "Go to Parent Folder",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent_up.update(cx, |v, cx| {
                            if let Some(parent) = v
                                .state
                                .active_window_mut()
                                .dual_pane
                                .active_tab_mut()
                                .pane_mut(which)
                                .go_up()
                            {
                                v.navigate_pane_to(which, parent, window, cx);
                            }
                        });
                    },
                )),
        )
        .into_any_element()
}

// ============================================================================
// Mode 1: Outline / List View (FileOutlineView.nib)
// ============================================================================

fn render_outline_view(
    which: SelectedPane,
    pane: &PaneState,
    nodes: &[VfsNode],
    conflict_mode: ConflictMode,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let sort_col = pane.view_options.sort_column;
    let sort_dir = pane.view_options.sort_direction;
    let text_px = pane.view_options.text_size.clamp(10, 18) as f32;
    let rel_dates = pane.view_options.show_relative_dates;

    div()
        .size_full()
        .flex()
        .flex_col()
        // Column headers
        .child(
            div()
                .h(px(26.))
                .px(px(10.))
                .bg(palette.surface_alt_bg)
                .border_b_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .child(render_sort_header(
                    which,
                    SortColumn::Name,
                    "Name",
                    (sort_col, sort_dir),
                    true,
                    palette,
                    cx,
                ))
                .child(render_sort_header(
                    which,
                    SortColumn::Size,
                    "Size",
                    (sort_col, sort_dir),
                    false,
                    palette,
                    cx,
                ))
                .child(render_sort_header(
                    which,
                    SortColumn::DateModified,
                    "Modified",
                    (sort_col, sort_dir),
                    false,
                    palette,
                    cx,
                ))
                .child(render_sort_header(
                    which,
                    SortColumn::Kind,
                    "Kind",
                    (sort_col, sort_dir),
                    false,
                    palette,
                    cx,
                )),
        )
        // Rows (virtualized via uniform_list so 10,000+ item folders only build visible rows)
        .child(if nodes.is_empty() {
            div()
                .id(("outline-empty", which as usize))
                .w_full()
                .flex_1()
                .min_h_0()
                .p(px(20.))
                .text_xs()
                .text_color(palette.text_muted)
                .child("Folder is empty")
                .into_any_element()
        } else {
            let nodes_rc: Rc<[VfsNode]> = Rc::from(nodes);
            let selected_set: Rc<HashSet<VfsPath>> =
                Rc::new(pane.selected_paths.iter().cloned().collect());
            let selected_vec: Rc<[VfsPath]> = Rc::from(pane.selected_paths.as_slice());
            let source_endpoint = match &pane.endpoint {
                PaneEndpointKind::Local { .. } => DragDropEndpoint::Local {
                    root_dir: PathBuf::from(pane.current_path.as_str()),
                },
                PaneEndpointKind::Remote { protocol, host, .. } => DragDropEndpoint::Remote {
                    protocol: *protocol,
                    host: host.clone(),
                    directory: pane.current_path.clone(),
                },
            };
            let view_ent = cx.entity();

            uniform_list(
                ("outline-scroll", which as usize),
                nodes_rc.len(),
                move |range, _window, _cx| {
                    let mut rows = Vec::with_capacity(range.len());
                    for ix in range {
                        let node = &nodes_rc[ix];
                        let selected = selected_set.contains(&node.path);
                        let row_bg = if selected {
                            palette.selection_bg
                        } else if ix % 2 == 1 {
                            palette.surface_alt_bg.opacity(0.6)
                        } else {
                            gpui::transparent_black()
                        };
                        let items = if selected && !selected_vec.is_empty() {
                            selected_vec.to_vec()
                        } else {
                            vec![node.path.clone()]
                        };
                        let label = if items.len() == 1 {
                            node.name.clone()
                        } else {
                            format!("{} items", items.len())
                        };
                        let drag_info = PaneDragInfo {
                            source_pane: which,
                            payload: DragDropPayload {
                                source_pane: which,
                                source_endpoint: source_endpoint.clone(),
                                items,
                                bypass_rules: false,
                                conflict_mode,
                            },
                            label,
                            position: Point::default(),
                        };

                        let node_clone = node.clone();
                        let right_path = node.path.clone();
                        let view_right = view_ent.clone();
                        let view_click = view_ent.clone();
                        let row_id = match which {
                            SelectedPane::Left => ("outline-row-l", ix),
                            SelectedPane::Right => ("outline-row-r", ix),
                        };
                        let tip_name: SharedString = node.name.clone().into();
                        let tip_meta: SharedString = format!(
                            "{} • {} • {}",
                            format_node_kind(node),
                            format_node_size(node),
                            format_node_date(node, rel_dates)
                        )
                        .into();

                        rows.push(
                            div()
                                .id(row_id)
                                .w_full()
                                .h(px(26.))
                                .px(px(10.))
                                .flex_none()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.))
                                .bg(row_bg)
                                .hover(move |s| s.bg(palette.accent_soft))
                                .cursor_pointer()
                                .tooltip(move |_, cx| {
                                    build_hover_tooltip(
                                        tip_name.clone(),
                                        Some(tip_meta.clone()),
                                        palette,
                                        cx,
                                    )
                                })
                                .on_drag(drag_info, |info: &PaneDragInfo, pos, _, cx| {
                                    let mut copy = info.clone();
                                    copy.position = pos;
                                    cx.new(|_| copy)
                                })
                                .on_mouse_down(
                                    MouseButton::Right,
                                    move |ev: &MouseDownEvent, _window, cx| {
                                        cx.stop_propagation();
                                        let rp = right_path.clone();
                                        view_right.update(cx, |v, cx| {
                                            v.select_node_for_context(which, &rp, cx);
                                            v.open_pane_context_menu(which, ev.position, cx);
                                        });
                                    },
                                )
                                .on_click(move |ev: &ClickEvent, window, cx| {
                                    let nc = node_clone.clone();
                                    let multi = ev.modifiers().platform || ev.modifiers().shift;
                                    let dbl = ev.click_count() >= 2;
                                    view_click.update(cx, |v, cx| {
                                        v.handle_node_click(which, &nc, multi, dbl, window, cx);
                                    });
                                })
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.))
                                        .overflow_hidden()
                                        .child(render_node_icon(node, 14.0, palette))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .text_size(px(text_px))
                                                .text_color(palette.text_primary)
                                                .truncate()
                                                .child(node.name.clone()),
                                        ),
                                )
                                .child(
                                    div()
                                        .w(px(80.))
                                        .flex_none()
                                        .text_right()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .child(format_node_size(node)),
                                )
                                .child(
                                    div()
                                        .w(px(120.))
                                        .flex_none()
                                        .text_right()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .child(format_node_date(node, rel_dates)),
                                )
                                .child(
                                    div()
                                        .w(px(72.))
                                        .flex_none()
                                        .text_right()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child(format_node_kind(node)),
                                ),
                        );
                    }
                    rows
                },
            )
            .w_full()
            .flex_1()
            .min_h_0()
            .into_any_element()
        })
        .into_any_element()
}

fn render_sort_header(
    which: SelectedPane,
    col: SortColumn,
    label: &'static str,
    active: (SortColumn, SortDirection),
    flex_grow: bool,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let (active_col, dir) = active;
    let arrow = if active_col == col {
        match dir {
            SortDirection::Ascending => " ▲",
            SortDirection::Descending => " ▼",
        }
    } else {
        ""
    };
    let width = match col {
        SortColumn::Name => px(120.),
        SortColumn::Size => px(80.),
        SortColumn::DateModified => px(120.),
        SortColumn::Kind => px(72.),
    };

    let hdr_id = match which {
        SelectedPane::Left => ("sort-hdr-l", col as usize),
        SelectedPane::Right => ("sort-hdr-r", col as usize),
    };

    div()
        .id(hdr_id)
        .when(flex_grow, |d| d.flex_1())
        .when(!flex_grow, |d| d.w(width).justify_end())
        .flex()
        .items_center()
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(if active_col == col {
            palette.accent
        } else {
            palette.text_secondary
        })
        .cursor_pointer()
        .on_click(cx.listener(move |v, _, _, cx| {
            v.state
                .active_window_mut()
                .dual_pane
                .active_tab_mut()
                .pane_mut(which)
                .set_sort(col);
            cx.notify();
        }))
        .child(format!("{label}{arrow}"))
        .into_any_element()
}

// ============================================================================
// Mode 2: Icon / Grid View (FileIconView.nib)
// ============================================================================

fn render_icon_view(
    which: SelectedPane,
    pane: &PaneState,
    nodes: &[VfsNode],
    conflict_mode: ConflictMode,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let icon_sz = pane.view_options.icon_size.clamp(28, 96) as f32;
    let card_w = (icon_sz + 48.0).max(96.0);

    div()
        .id(("icon-scroll", which as usize))
        .size_full()
        .overflow_y_scroll()
        .p(px(12.))
        .child(
            div()
                .w_full()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap(px(10.))
                .when(nodes.is_empty(), |d| {
                    d.child(
                        div()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child("Folder is empty"),
                    )
                })
                .children(nodes.iter().enumerate().map(|(ix, node)| {
                    let selected = pane.selected_paths.contains(&node.path);
                    let node_clone = node.clone();
                    let node_right = node.clone();
                    let drag_info = build_drag_info(which, pane, &node_clone, conflict_mode);

                    let card_id = match which {
                        SelectedPane::Left => ("icon-card-l", ix),
                        SelectedPane::Right => ("icon-card-r", ix),
                    };
                    let tip_name: SharedString = node.name.clone().into();
                    let tip_meta: SharedString = format!(
                        "{} • {} • {}",
                        format_node_kind(node),
                        format_node_size(node),
                        format_node_date(node, pane.view_options.show_relative_dates)
                    )
                    .into();

                    div()
                        .id(card_id)
                        .w(px(card_w))
                        .p(px(8.))
                        .rounded(px(8.))
                        .bg(if selected {
                            palette.selection_bg
                        } else {
                            palette.surface_alt_bg
                        })
                        .border_1()
                        .border_color(if selected {
                            palette.accent
                        } else {
                            palette.border_subtle
                        })
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(6.))
                        .cursor_pointer()
                        .hover(move |s| s.bg(palette.accent_soft))
                        .tooltip(move |_, cx| {
                            build_hover_tooltip(
                                tip_name.clone(),
                                Some(tip_meta.clone()),
                                palette,
                                cx,
                            )
                        })
                        .on_drag(drag_info, |info: &PaneDragInfo, pos, _, cx| {
                            let mut copy = info.clone();
                            copy.position = pos;
                            cx.new(|_| copy)
                        })
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                v.select_node_for_context(which, &node_right.path, cx);
                                v.open_pane_context_menu(which, ev.position, cx);
                            }),
                        )
                        .on_click(cx.listener(move |v, ev: &gpui::ClickEvent, window, cx| {
                            v.handle_node_click(
                                which,
                                &node_clone,
                                ev.modifiers().platform || ev.modifiers().shift,
                                ev.click_count() >= 2,
                                window,
                                cx,
                            );
                        }))
                        .child(render_node_icon(node, icon_sz, palette))
                        .child(
                            div()
                                .w_full()
                                .text_center()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(node.name.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .child(format_node_size(node)),
                        )
                })),
        )
        .into_any_element()
}

// ============================================================================
// Mode 3: Column / Miller Columns View (FileColumnView.nib)
// ============================================================================

fn render_column_view(
    which: SelectedPane,
    pane: &PaneState,
    nodes: &[VfsNode],
    conflict_mode: ConflictMode,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let columns = if pane.column_browser.columns.is_empty() {
        vec![crate::state::ColumnLevel {
            path: pane.current_path.clone(),
            entries: nodes.to_vec(),
            selected_path: pane.selected_paths.first().cloned(),
        }]
    } else {
        pane.column_browser.columns.clone()
    };
    let preview_node = pane.column_browser.preview_node.clone();

    div()
        .id(("miller-scroll", which as usize))
        .size_full()
        .overflow_x_scroll()
        .flex()
        .flex_row()
        .children(columns.into_iter().enumerate().map(|(col_ix, col)| {
            let col_id = match which {
                SelectedPane::Left => ("miller-col-l", col_ix),
                SelectedPane::Right => ("miller-col-r", col_ix),
            };
            div()
                .id(col_id)
                .w(px(210.))
                .h_full()
                .flex_none()
                .border_r_1()
                .border_color(palette.border)
                .overflow_y_scroll()
                .p(px(4.))
                .flex()
                .flex_col()
                .gap(px(2.))
                .children(col.entries.into_iter().enumerate().map(|(row_ix, node)| {
                    let is_sel = col.selected_path.as_ref() == Some(&node.path)
                        || pane.selected_paths.contains(&node.path);
                    let node_clone = node.clone();
                    let node_right = node.clone();
                    let drag_info = build_drag_info(which, pane, &node_clone, conflict_mode);
                    let row_id = gpui::ElementId::Name(
                        format!("miller-row-{}-{}-{}", which as usize, col_ix, row_ix).into(),
                    );
                    let tip_name: SharedString = node.name.clone().into();
                    let tip_meta: SharedString = format!(
                        "{} • {} • {}",
                        format_node_kind(&node),
                        format_node_size(&node),
                        format_node_date(&node, pane.view_options.show_relative_dates)
                    )
                    .into();
                    div()
                        .id(row_id)
                        .px(px(8.))
                        .py(px(5.))
                        .rounded(px(5.))
                        .bg(if is_sel {
                            palette.selection_bg
                        } else {
                            gpui::transparent_black()
                        })
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .cursor_pointer()
                        .hover(move |s| s.bg(palette.accent_soft))
                        .tooltip(move |_, cx| {
                            build_hover_tooltip(
                                tip_name.clone(),
                                Some(tip_meta.clone()),
                                palette,
                                cx,
                            )
                        })
                        .on_drag(drag_info, |info: &PaneDragInfo, pos, _, cx| {
                            let mut copy = info.clone();
                            copy.position = pos;
                            cx.new(|_| copy)
                        })
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                v.select_node_for_context(which, &node_right.path, cx);
                                v.open_pane_context_menu(which, ev.position, cx);
                            }),
                        )
                        .on_click(cx.listener(move |v, ev: &gpui::ClickEvent, window, cx| {
                            v.handle_miller_column_click(
                                which,
                                col_ix,
                                &node_clone,
                                ev.click_count() >= 2,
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
                                .child(render_node_icon(&node, 13.0, palette))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(palette.text_primary)
                                        .truncate()
                                        .child(node.name.clone()),
                                ),
                        )
                        .when(node.kind.is_folder_like(), |d| {
                            d.child(
                                div()
                                    .flex_none()
                                    .text_xs()
                                    .text_color(palette.text_muted)
                                    .child("▸"),
                            )
                        })
                }))
        }))
        .when_some(preview_node, |row, pnode| {
            let pnode_ql = pnode.clone();
            let view_ent = cx.entity();
            row.child(
                div()
                    .w(px(230.))
                    .h_full()
                    .flex_none()
                    .p(px(12.))
                    .bg(palette.surface_alt_bg)
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.))
                    .child(render_node_icon(&pnode, 52.0, palette))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(palette.text_primary)
                            .text_center()
                            .child(pnode.name.clone()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.text_secondary)
                            .child(format!(
                                "{} • {}",
                                format_node_kind(&pnode),
                                format_node_size(&pnode)
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child(format_node_date(
                                &pnode,
                                pane.view_options.show_relative_dates,
                            )),
                    )
                    .child(render_button(
                        ("col-ql-btn", which as usize),
                        "Quick Look",
                        ButtonVariant::Secondary,
                        false,
                        palette,
                        move |window, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.open_quicklook_for_node(which, &pnode_ql, window, cx);
                            });
                        },
                    )),
            )
        })
        .into_any_element()
}

// ============================================================================
// Mode 4: Gallery / CoverFlow View (FlowViewController parity)
// ============================================================================

fn render_gallery_view(
    which: SelectedPane,
    pane: &PaneState,
    nodes: &[VfsNode],
    conflict_mode: ConflictMode,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    if nodes.is_empty() {
        return div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .text_xs()
            .text_color(palette.text_muted)
            .child("Folder is empty")
            .into_any_element();
    }

    let idx = pane
        .gallery
        .selected_index
        .min(nodes.len().saturating_sub(1));
    let hero = &nodes[idx];
    let hero_clone = hero.clone();
    let hero_ql = hero.clone();
    let view_ent_open = cx.entity();
    let view_ent_ql = cx.entity();

    div()
        .size_full()
        .flex()
        .flex_col()
        // Hero preview stage
        .child(
            div()
                .flex_1()
                .w_full()
                .p(px(16.))
                .bg(palette.surface_alt_bg)
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(10.))
                .child(render_node_icon(hero, 76.0, palette))
                .child({
                    let hero_tip: SharedString = hero.name.clone().into();
                    div()
                        .id(("gal-hero-name", which as usize))
                        .max_w_full()
                        .text_sm()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_primary)
                        .truncate()
                        .tooltip(move |_, cx| {
                            build_hover_tooltip(hero_tip.clone(), None, palette, cx)
                        })
                        .child(hero.name.clone())
                })
                .when(pane.gallery.show_metadata_strip, |col| {
                    col.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .text_xs()
                            .text_color(palette.text_secondary)
                            .child(format_node_kind(hero))
                            .child(format_node_size(hero))
                            .child(format_node_date(
                                hero,
                                pane.view_options.show_relative_dates,
                            )),
                    )
                })
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .child(render_button(
                            ("gal-open-btn", which as usize),
                            if hero.kind.is_folder_like() {
                                "Open Folder"
                            } else {
                                "Edit / Transfer"
                            },
                            ButtonVariant::Primary,
                            false,
                            palette,
                            move |window, cx| {
                                let n = hero_clone.clone();
                                view_ent_open.update(cx, |v, cx| {
                                    v.handle_node_click(which, &n, false, true, window, cx);
                                });
                            },
                        ))
                        .child(render_button(
                            ("gal-ql-btn", which as usize),
                            "Quick Look",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            move |window, cx| {
                                let n = hero_ql.clone();
                                view_ent_ql.update(cx, |v, cx| {
                                    v.open_quicklook_for_node(which, &n, window, cx);
                                });
                            },
                        )),
                ),
        )
        // Bottom horizontal filmstrip
        .child(
            div()
                .id(("gal-strip", which as usize))
                .h(px(96.))
                .w_full()
                .px(px(10.))
                .py(px(8.))
                .bg(palette.surface_bg)
                .border_t_1()
                .border_color(palette.border)
                .overflow_x_scroll()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(8.))
                .children(nodes.iter().enumerate().map(|(item_ix, node)| {
                    let is_active = item_ix == idx;
                    let node_clone = node.clone();
                    let node_right = node.clone();
                    let drag_info = build_drag_info(which, pane, &node_clone, conflict_mode);
                    let thumb_id = match which {
                        SelectedPane::Left => ("gal-thumb-l", item_ix),
                        SelectedPane::Right => ("gal-thumb-r", item_ix),
                    };
                    let tip_name: SharedString = node.name.clone().into();
                    let tip_meta: SharedString =
                        format!("{} • {}", format_node_kind(node), format_node_size(node)).into();
                    div()
                        .id(thumb_id)
                        .w(px(84.))
                        .h(px(76.))
                        .flex_none()
                        .p(px(6.))
                        .rounded(px(7.))
                        .bg(if is_active {
                            palette.selection_bg
                        } else {
                            palette.surface_alt_bg
                        })
                        .border_1()
                        .border_color(if is_active {
                            palette.accent
                        } else {
                            palette.border_subtle
                        })
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(4.))
                        .cursor_pointer()
                        .tooltip(move |_, cx| {
                            build_hover_tooltip(
                                tip_name.clone(),
                                Some(tip_meta.clone()),
                                palette,
                                cx,
                            )
                        })
                        .on_drag(drag_info, |info: &PaneDragInfo, pos, _, cx| {
                            let mut copy = info.clone();
                            copy.position = pos;
                            cx.new(|_| copy)
                        })
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                v.select_node_for_context(which, &node_right.path, cx);
                                v.open_pane_context_menu(which, ev.position, cx);
                            }),
                        )
                        .on_click(cx.listener(move |v, ev: &gpui::ClickEvent, window, cx| {
                            let pane_mut = v
                                .state
                                .active_window_mut()
                                .dual_pane
                                .active_tab_mut()
                                .pane_mut(which);
                            pane_mut.gallery.selected_index = item_ix;
                            pane_mut.select_single(node_clone.path.clone());
                            if ev.click_count() >= 2 {
                                v.handle_node_click(which, &node_clone, false, true, window, cx);
                            } else {
                                cx.notify();
                            }
                        }))
                        .child(render_node_icon(node, 28.0, palette))
                        .child(
                            div()
                                .w_full()
                                .text_center()
                                .text_xs()
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(node.name.clone()),
                        )
                })),
        )
        .into_any_element()
}

// ============================================================================
// Helpers
// ============================================================================

fn build_drag_info(
    which: SelectedPane,
    pane: &PaneState,
    node: &VfsNode,
    conflict_mode: ConflictMode,
) -> PaneDragInfo {
    let items = if pane.selected_paths.contains(&node.path) && !pane.selected_paths.is_empty() {
        pane.selected_paths.clone()
    } else {
        vec![node.path.clone()]
    };
    let source_endpoint = match &pane.endpoint {
        PaneEndpointKind::Local { .. } => DragDropEndpoint::Local {
            root_dir: PathBuf::from(pane.current_path.as_str()),
        },
        PaneEndpointKind::Remote { protocol, host, .. } => DragDropEndpoint::Remote {
            protocol: *protocol,
            host: host.clone(),
            directory: pane.current_path.clone(),
        },
    };
    let label = if items.len() == 1 {
        node.name.clone()
    } else {
        format!("{} items", items.len())
    };
    PaneDragInfo {
        source_pane: which,
        payload: DragDropPayload {
            source_pane: which,
            source_endpoint,
            items,
            bypass_rules: false,
            conflict_mode,
        },
        label,
        position: Point::default(),
    }
}

fn render_node_icon(node: &VfsNode, size_px: f32, palette: ThemePalette) -> AnyElement {
    match node.kind {
        NodeKind::Folder | NodeKind::SmartFolder => {
            render_icon(IconKind::Folder, size_px, palette.folder_tint)
        }
        NodeKind::Alias => render_icon(IconKind::Symlink, size_px, palette.remote_tint),
        NodeKind::File => render_icon(IconKind::File, size_px, palette.file_tint),
    }
}

fn format_node_size(node: &VfsNode) -> String {
    if node.kind.is_folder_like() {
        return "--".to_string();
    }
    let b = node.size_bytes;
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else if b < 1024 * 1024 * 1024 {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn format_node_date(node: &VfsNode, relative: bool) -> String {
    match node.modified_at {
        Some(dt) => {
            if relative {
                let secs = chrono::Utc::now().signed_duration_since(dt).num_seconds();
                if (0..60).contains(&secs) {
                    "Just now".to_string()
                } else if (60..3600).contains(&secs) {
                    format!("{}m ago", secs / 60)
                } else if (3600..86_400).contains(&secs) {
                    format!("{}h ago", secs / 3600)
                } else if (86_400..7 * 86_400).contains(&secs) {
                    format!("{}d ago", secs / 86_400)
                } else {
                    dt.format("%Y-%m-%d %H:%M").to_string()
                }
            } else {
                dt.format("%Y-%m-%d %H:%M").to_string()
            }
        }
        None => "--".to_string(),
    }
}

fn format_node_kind(node: &VfsNode) -> &'static str {
    match node.kind {
        NodeKind::Folder => "Folder",
        NodeKind::SmartFolder => "Smart Folder",
        NodeKind::Alias => "Alias",
        NodeKind::File => "File",
    }
}
