use crate::state::{ActiveSheet, FileViewMode, MenuCommand};
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, build_hover_tooltip, render_badge, render_button, render_icon_button,
};
use gpui::{AnyElement, Context, SharedString, Window, div, prelude::*, px};

pub fn render_toolbar(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let win = view.state.active_window();
    let tab = win.dual_pane.active_tab();
    let focused_pane = tab.focused_pane();
    let view_mode = focused_pane.view_mode;
    let split_mode = tab.split_mode;
    let link_nav = tab.link_folder_navigation;
    let show_places = !win.dual_pane.places.collapsed;
    let show_hidden = focused_pane.show_hidden;
    let quick_filter_active = focused_pane.quick_filter.active;
    let transcript_open = view.state.transcript_drawer.open;
    let active_jobs = view.state.activity_hud.active_count();
    let failed_jobs = view.state.activity_hud.failed_count();
    let active_pct: Option<u8> = if active_jobs > 0 {
        view.state.activity_hud.progress.total_bytes.map(|tb| {
            if tb == 0 {
                100
            } else {
                ((view.state.activity_hud.progress.bytes_transferred as f64 * 100.0 / tb as f64)
                    .clamp(0.0, 100.0)) as u8
            }
        })
    } else {
        None
    };
    let can_back = !focused_pane.history_back.is_empty();
    let can_forward = !focused_pane.history_forward.is_empty();
    let tabs_meta: Vec<(usize, String, bool, bool)> = win
        .dual_pane
        .tabs
        .iter()
        .enumerate()
        .map(|(ix, t)| {
            (
                ix,
                t.title.clone(),
                ix == win.dual_pane.active_tab_index,
                t.right_pane.endpoint.is_remote()
                    && !matches!(
                        &t.right_pane.endpoint,
                        crate::state::PaneEndpointKind::Remote { host, .. } if host.is_empty()
                    ),
            )
        })
        .collect();

    div()
        .w_full()
        .flex()
        .flex_col()
        .bg(palette.toolbar_bg)
        .border_b_1()
        .border_color(palette.border)
        .child(
            // Primary macOS-style unified toolbar row
            div()
                .h(px(44.))
                .px(px(10.))
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    // Left cluster: Places toggle, History Back/Forward, View Mode switcher, Split/Link
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(4.))
                        .child(render_icon_button(
                            "tb-places",
                            IconKind::Sidebar,
                            show_places,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::TogglePlacesBar,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(div().w(px(1.)).h(px(18.)).mx(px(2.)).bg(palette.border))
                        .child(render_icon_button(
                            "tb-back",
                            IconKind::Back,
                            can_back,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(MenuCommand::Back, window, cx);
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button(
                            "tb-forward",
                            IconKind::Forward,
                            can_forward,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(MenuCommand::Forward, window, cx);
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button("tb-up", IconKind::Up, false, palette, {
                            let view_ent = cx.entity();
                            move |window, cx| {
                                view_ent.update(cx, |v, cx| {
                                    v.execute_menu_command(
                                        MenuCommand::EnclosingFolder,
                                        window,
                                        cx,
                                    );
                                });
                            }
                        }))
                        .child(div().w(px(1.)).h(px(18.)).mx(px(2.)).bg(palette.border))
                        // 4 View Modes segmented group
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(2.))
                                .p(px(2.))
                                .rounded(px(6.))
                                .bg(palette.surface_alt_bg)
                                .border_1()
                                .border_color(palette.border_subtle)
                                .children(
                                    [
                                        (
                                            FileViewMode::Icon,
                                            IconKind::IconMode,
                                            MenuCommand::ViewModeIcon,
                                            "vm-icon",
                                        ),
                                        (
                                            FileViewMode::Outline,
                                            IconKind::ListMode,
                                            MenuCommand::ViewModeOutline,
                                            "vm-outline",
                                        ),
                                        (
                                            FileViewMode::Column,
                                            IconKind::ColumnMode,
                                            MenuCommand::ViewModeColumn,
                                            "vm-col",
                                        ),
                                        (
                                            FileViewMode::Gallery,
                                            IconKind::GalleryMode,
                                            MenuCommand::ViewModeGallery,
                                            "vm-gallery",
                                        ),
                                    ]
                                    .into_iter()
                                    .map(
                                        |(mode, icon, cmd, id_str)| {
                                            let view_ent = cx.entity();
                                            render_icon_button(
                                                id_str,
                                                icon,
                                                view_mode == mode,
                                                palette,
                                                move |window, cx| {
                                                    view_ent.update(cx, |v, cx| {
                                                        v.execute_menu_command(cmd, window, cx)
                                                    });
                                                },
                                            )
                                        },
                                    ),
                                ),
                        )
                        .child(div().w(px(1.)).h(px(18.)).mx(px(2.)).bg(palette.border))
                        .child(render_icon_button(
                            "tb-split",
                            if split_mode {
                                IconKind::Split
                            } else {
                                IconKind::Single
                            },
                            split_mode,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.state.active_window_mut().dual_pane.toggle_split_pane();
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button(
                            "tb-link-nav",
                            IconKind::Link,
                            link_nav,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::ToggleLinkNavigation,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button(
                            "tb-hidden",
                            IconKind::Eye,
                            show_hidden,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::ToggleHiddenFiles,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        )),
                )
                .child(
                    // Center cluster: Quick Filter input + Connect + Servers + Sync
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(render_button(
                            "tb-connect",
                            "Connect",
                            ButtonVariant::Primary,
                            false,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(MenuCommand::Connect, window, cx);
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "tb-servers",
                            "Servers",
                            ButtonVariant::Secondary,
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
                        ))
                        .child(render_button(
                            "tb-sync",
                            "Sync",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::Synchronize,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "tb-transfer",
                            "Transfer",
                            ButtonVariant::Secondary,
                            false,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::TransferSelected,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(
                            div()
                                .w(px(180.))
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(4.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .child(view.inputs.quick_filter.clone()),
                                )
                                .when(quick_filter_active, |d| {
                                    let view_ent = cx.entity();
                                    d.child(render_icon_button(
                                        "tb-clear-filter",
                                        IconKind::Close,
                                        false,
                                        palette,
                                        move |window, cx| {
                                            view_ent.update(cx, |v, cx| {
                                                let pane = v
                                                    .state
                                                    .active_window_mut()
                                                    .dual_pane
                                                    .active_tab_mut()
                                                    .focused_pane_mut();
                                                pane.quick_filter.active = false;
                                                pane.quick_filter.query.clear();
                                                v.inputs.quick_filter.update(cx, |inp, cx| {
                                                    inp.set_text("", cx);
                                                });
                                                let _ = window;
                                                cx.notify();
                                            });
                                        },
                                    ))
                                }),
                        ),
                )
                .child(
                    // Right cluster: Refresh, Activity HUD, Transcript, Inspector, Settings
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(4.))
                        .child(render_icon_button(
                            "tb-refresh",
                            IconKind::Refresh,
                            false,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(MenuCommand::Refresh, window, cx);
                                    });
                                }
                            },
                        ))
                        .child(
                            div()
                                .id("tb-activity-btn")
                                .h(px(26.))
                                .px(px(8.))
                                .rounded(px(6.))
                                .flex()
                                .items_center()
                                .gap(px(5.))
                                .bg(if view.activity_popover_open || active_jobs > 0 {
                                    palette.accent_soft
                                } else {
                                    palette.surface_alt_bg
                                })
                                .border_1()
                                .border_color(if active_jobs > 0 {
                                    palette.accent
                                } else {
                                    palette.border_subtle
                                })
                                .cursor_pointer()
                                .hover(move |s| s.bg(palette.accent_soft))
                                .on_click(cx.listener(|v, _, window, cx| {
                                    v.execute_menu_command(
                                        MenuCommand::ToggleActivityPopover,
                                        window,
                                        cx,
                                    );
                                }))
                                .child(render_icon(
                                    IconKind::Activity,
                                    14.0,
                                    if active_jobs > 0 {
                                        palette.accent
                                    } else {
                                        palette.text_secondary
                                    },
                                ))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(if active_jobs > 0 {
                                            gpui::FontWeight::SEMIBOLD
                                        } else {
                                            gpui::FontWeight::NORMAL
                                        })
                                        .text_color(if active_jobs > 0 {
                                            palette.accent
                                        } else {
                                            palette.text_primary
                                        })
                                        .child(match (active_jobs, active_pct) {
                                            (0, _) => "0".to_string(),
                                            (n, Some(pct)) => format!("{n} active • {pct}%"),
                                            (n, None) => format!("{n} active…"),
                                        }),
                                )
                                .when(failed_jobs > 0, |d| {
                                    d.child(render_badge(
                                        format!("!{failed_jobs}"),
                                        palette.danger_soft,
                                        palette.danger,
                                    ))
                                }),
                        )
                        .child(render_icon_button(
                            "tb-transcript",
                            IconKind::Transcript,
                            transcript_open,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::ToggleTranscriptDrawer,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button(
                            "tb-info",
                            IconKind::Info,
                            tab.inspector_open,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::ToggleInspector,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ))
                        .child(render_icon_button(
                            "tb-settings",
                            IconKind::Settings,
                            view.state.active_window().active_sheet == ActiveSheet::Preferences,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |window, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        v.execute_menu_command(
                                            MenuCommand::OpenPreferences,
                                            window,
                                            cx,
                                        );
                                    });
                                }
                            },
                        )),
                ),
        )
        .child(
            // Browser Tab Strip
            div()
                .id("tab-strip-scroll")
                .w_full()
                .h(px(30.))
                .px(px(8.))
                .bg(palette.window_bg)
                .border_t_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_row()
                .items_center()
                .gap(px(4.))
                .overflow_x_scroll()
                .children(tabs_meta.into_iter().map(|(ix, title, active, connected)| {
                    let tab_bg = if active {
                        palette.surface_bg
                    } else {
                        palette.sidebar_bg
                    };
                    let tip_title: SharedString = title.clone().into();
                    div()
                        .id(("tab-item", ix))
                        .h(px(24.))
                        .max_w(px(220.))
                        .min_w(px(110.))
                        .px(px(8.))
                        .rounded(px(5.))
                        .bg(tab_bg)
                        .border_1()
                        .border_color(if active {
                            palette.border
                        } else {
                            palette.border_subtle
                        })
                        .flex_none()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(6.))
                        .cursor_pointer()
                        .tooltip(move |_, cx| {
                            build_hover_tooltip(tip_title.clone(), None, palette, cx)
                        })
                        .on_click(cx.listener(move |v, _, _, cx| {
                            v.state.active_window_mut().dual_pane.select_tab(ix);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap(px(5.))
                                .overflow_hidden()
                                .child(div().w(px(7.)).h(px(7.)).flex_none().rounded(px(4.)).bg(
                                    if connected {
                                        palette.success
                                    } else {
                                        palette.text_muted.opacity(0.45)
                                    },
                                ))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(if active {
                                            gpui::FontWeight::SEMIBOLD
                                        } else {
                                            gpui::FontWeight::NORMAL
                                        })
                                        .text_color(palette.text_primary)
                                        .truncate()
                                        .child(title),
                                ),
                        )
                        .child(
                            div()
                                .id(("tab-close", ix))
                                .w(px(14.))
                                .h(px(14.))
                                .flex_none()
                                .rounded(px(3.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .hover(move |s| s.bg(palette.danger_soft))
                                .on_click(cx.listener(move |v, _, window, cx| {
                                    cx.stop_propagation();
                                    let tab_id = v
                                        .state
                                        .active_window()
                                        .dual_pane
                                        .tabs
                                        .get(ix)
                                        .map(|t| t.id);
                                    if v.state.active_window_mut().dual_pane.close_tab(ix) {
                                        if let Some(id) = tab_id {
                                            v.engine.cleanup_tab_staging(id);
                                            let bridge = v.engine.clone();
                                            v.spawn_engine(
                                                window,
                                                cx,
                                                async move {
                                                    bridge.disconnect_tab(id).await;
                                                },
                                                |_, _, _, _| {},
                                            );
                                        }
                                        cx.notify();
                                    }
                                }))
                                .child(render_icon(IconKind::Close, 10.0, palette.text_muted)),
                        )
                }))
                .child(render_icon_button(
                    "tb-new-tab",
                    IconKind::Plus,
                    false,
                    palette,
                    {
                        let view_ent = cx.entity();
                        move |window, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.execute_menu_command(MenuCommand::NewTab, window, cx);
                            });
                        }
                    },
                )),
        )
        .into_any_element()
}
