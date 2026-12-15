use crate::state::{NewItemKind, PaneEndpointKind, SelectedPane, SortColumn, SortDirection};
use crate::ui::RootWindowView;
use crate::ui::theme::ThemePalette;
use crate::ui::widgets::{
    ButtonVariant, render_button, render_checkbox, render_field_row, render_modal_overlay,
    render_popover_panel,
};
use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use rusmit_vfs::{FilePermissions, VfsPath};
use std::path::PathBuf;

pub fn render_raw_command_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.raw_command.clone();
    let view_ent_close = cx.entity();
    let view_ent_send = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(render_field_row(
            "Command",
            palette,
            view.inputs.raw_command.clone(),
        ))
        .when(!model.history.is_empty(), |col| {
            col.child(
                div().flex().flex_row().flex_wrap().gap(px(5.)).children(
                    model
                        .history
                        .iter()
                        .rev()
                        .take(6)
                        .enumerate()
                        .map(|(ix, cmd)| {
                            let c = cmd.clone();
                            div()
                                .id(("raw-hist", ix))
                                .px(px(7.))
                                .py(px(3.))
                                .rounded(px(4.))
                                .bg(palette.badge_bg)
                                .text_xs()
                                .text_color(palette.text_secondary)
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state.raw_command.command = c.clone();
                                    v.inputs
                                        .raw_command
                                        .update(cx, |inp, cx| inp.set_text(&c, cx));
                                    cx.notify();
                                }))
                                .child(cmd.clone())
                        }),
                ),
            )
        })
        .when(
            model.response_open || !model.response_text.is_empty(),
            |col| {
                col.child(
                    div()
                        .id("raw-resp-box")
                        .max_h(px(220.))
                        .overflow_y_scroll()
                        .p(px(10.))
                        .rounded(px(6.))
                        .bg(palette.surface_bg)
                        .border_1()
                        .border_color(palette.border)
                        .text_xs()
                        .text_color(palette.text_primary)
                        .child(model.response_text.clone()),
                )
            },
        )
        .when_some(model.error, |col, err| {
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
            "raw-close",
            "Close",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "raw-send",
            if model.running {
                "Sending…"
            } else {
                "Send Command"
            },
            ButtonVariant::Primary,
            model.running,
            palette,
            move |window, cx| {
                view_ent_send.update(cx, |v, cx| v.execute_raw_command(window, cx));
            },
        ));

    render_modal_overlay(
        "raw-command-modal",
        "Send Raw Command",
        540.0,
        460.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_go_to_folder_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.go_to_folder.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_go = cx.entity();

    let body = div()
        .w_full()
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
                        .child("Target Pane"),
                )
                .children(
                    [
                        (SelectedPane::Left, "Local / Left Pane"),
                        (SelectedPane::Right, "Remote / Right Pane"),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(ix, (pane, lbl))| {
                        let active = model.target_pane == pane;
                        div()
                            .id(("goto-pane", ix))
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
                                v.state.go_to_folder.target_pane = pane;
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .child(render_field_row(
            "Folder Path",
            palette,
            view.inputs.go_to_path.clone(),
        ))
        .when(!model.recent_paths.is_empty(), |col| {
            col.child(
                div().flex().flex_row().flex_wrap().gap(px(5.)).children(
                    model
                        .recent_paths
                        .iter()
                        .rev()
                        .take(6)
                        .enumerate()
                        .map(|(ix, p)| {
                            let pc = p.clone();
                            div()
                                .id(("goto-recent", ix))
                                .px(px(7.))
                                .py(px(3.))
                                .rounded(px(4.))
                                .bg(palette.badge_bg)
                                .text_xs()
                                .text_color(palette.text_secondary)
                                .cursor_pointer()
                                .on_click(cx.listener(move |v, _, _, cx| {
                                    v.state.go_to_folder.path_input = pc.clone();
                                    v.inputs
                                        .go_to_path
                                        .update(cx, |inp, cx| inp.set_text(&pc, cx));
                                    cx.notify();
                                }))
                                .child(p.clone())
                        }),
                ),
            )
        })
        .when_some(model.error, |col, err| {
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
            "goto-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "goto-submit",
            "Go",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_go.update(cx, |v, cx| v.submit_go_to_folder(window, cx));
            },
        ));

    render_modal_overlay(
        "go-to-folder-modal",
        "Go to Folder",
        480.0,
        340.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_move_files_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.move_files.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_move = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        .child(
            div()
                .text_xs()
                .text_color(palette.text_secondary)
                .child(format!("Moving {} item(s):", model.source_paths.len())),
        )
        .child(
            div()
                .id("move-src-list")
                .max_h(px(110.))
                .overflow_y_scroll()
                .p(px(6.))
                .rounded(px(6.))
                .bg(palette.surface_alt_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(2.))
                .children(model.source_paths.iter().map(|p| {
                    div()
                        .text_xs()
                        .text_color(palette.text_primary)
                        .child(p.as_str().to_string())
                })),
        )
        .child(render_field_row(
            "Destination Folder",
            palette,
            view.inputs.move_dest_dir.clone(),
        ))
        .when_some(model.error, |col, err| {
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
            "move-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "move-submit",
            "Move",
            ButtonVariant::Primary,
            model.source_paths.is_empty(),
            palette,
            move |window, cx| {
                view_ent_move.update(cx, |v, cx| v.submit_move_files(window, cx));
            },
        ));

    render_modal_overlay(
        "move-files-modal",
        "Move Items",
        480.0,
        360.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_new_item_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.new_item.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_create = cx.entity();

    let body = div()
        .w_full()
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
                        .child("Item Type"),
                )
                .children(
                    [
                        (NewItemKind::Folder, "Folder"),
                        (NewItemKind::File, "File"),
                        (NewItemKind::Symlink, "Symbolic Link"),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(ix, (kind, lbl))| {
                        let active = model.kind == kind;
                        div()
                            .id(("ni-kind", ix))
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
                                v.state.new_item.kind = kind;
                                cx.notify();
                            }))
                            .child(lbl)
                    }),
                ),
        )
        .child(render_field_row(
            "Name",
            palette,
            view.inputs.new_item_name.clone(),
        ))
        .when(model.kind == NewItemKind::Symlink, |col| {
            col.child(render_field_row(
                "Target Path",
                palette,
                view.inputs.new_item_target.clone(),
            ))
        })
        .when(model.kind == NewItemKind::Folder, |col| {
            col.child(render_field_row(
                "Permissions (Octal)",
                palette,
                view.inputs.new_item_perms.clone(),
            ))
        })
        .when_some(model.error, |col, err| {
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
            "ni-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "ni-create",
            "Create",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_create.update(cx, |v, cx| v.submit_new_item(window, cx));
            },
        ));

    render_modal_overlay(
        "new-item-modal",
        match model.kind {
            NewItemKind::Folder => "New Folder",
            NewItemKind::File => "New File",
            NewItemKind::Symlink => "New Symbolic Link",
        },
        460.0,
        330.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_view_options_popover(
    view: &mut RootWindowView,
    palette: ThemePalette,
    window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    if !view.view_options_popover_open {
        return div().into_any_element();
    }
    let pane = view
        .state
        .active_window()
        .dual_pane
        .active_tab()
        .focused_pane()
        .clone();
    let opts = pane.view_options.clone();
    let which = view
        .state
        .active_window()
        .dual_pane
        .active_tab()
        .active_pane;
    let view_ent_close = cx.entity();

    let content = div()
        .w_full()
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
                        .text_color(palette.text_primary)
                        .child("View Options"),
                )
                .child(render_button(
                    "vo-done",
                    "Done",
                    ButtonVariant::Ghost,
                    false,
                    palette,
                    move |_, cx| {
                        view_ent_close.update(cx, |v, cx| {
                            v.view_options_popover_open = false;
                            cx.notify();
                        });
                    },
                )),
        )
        // Icon size stepper
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format!("Icon Size: {} px", opts.icon_size)),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(4.))
                        .child(render_button(
                            "vo-icon-dec",
                            "-",
                            ButtonVariant::Secondary,
                            opts.icon_size <= 28,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let p = v
                                            .state
                                            .active_window_mut()
                                            .dual_pane
                                            .active_tab_mut()
                                            .pane_mut(which);
                                        p.view_options.icon_size =
                                            step_icon_size(p.view_options.icon_size, -8);
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "vo-icon-inc",
                            "+",
                            ButtonVariant::Secondary,
                            opts.icon_size >= 96,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let p = v
                                            .state
                                            .active_window_mut()
                                            .dual_pane
                                            .active_tab_mut()
                                            .pane_mut(which);
                                        p.view_options.icon_size =
                                            step_icon_size(p.view_options.icon_size, 8);
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        // Text size stepper
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(format!("Text Size: {} pt", opts.text_size)),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(4.))
                        .child(render_button(
                            "vo-txt-dec",
                            "-",
                            ButtonVariant::Secondary,
                            opts.text_size <= 10,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let p = v
                                            .state
                                            .active_window_mut()
                                            .dual_pane
                                            .active_tab_mut()
                                            .pane_mut(which);
                                        p.view_options.text_size =
                                            step_text_size(p.view_options.text_size, -1);
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_button(
                            "vo-txt-inc",
                            "+",
                            ButtonVariant::Secondary,
                            opts.text_size >= 18,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let p = v
                                            .state
                                            .active_window_mut()
                                            .dual_pane
                                            .active_tab_mut()
                                            .pane_mut(which);
                                        p.view_options.text_size =
                                            step_text_size(p.view_options.text_size, 1);
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        .child(render_checkbox(
            "vo-folders-first",
            "Keep Folders Sorted on Top",
            opts.show_folders_first,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let p = v
                            .state
                            .active_window_mut()
                            .dual_pane
                            .active_tab_mut()
                            .pane_mut(which);
                        p.view_options.show_folders_first = !p.view_options.show_folders_first;
                        let mut nodes = std::mem::take(&mut p.nodes);
                        p.sort_nodes(&mut nodes);
                        p.nodes = nodes;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_checkbox(
            "vo-rel-dates",
            "Use Relative Dates",
            opts.show_relative_dates,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let p = v
                            .state
                            .active_window_mut()
                            .dual_pane
                            .active_tab_mut()
                            .pane_mut(which);
                        p.view_options.show_relative_dates = !p.view_options.show_relative_dates;
                        cx.notify();
                    });
                }
            },
        ))
        .child(render_checkbox(
            "vo-calc-sizes",
            "Calculate All Folder Sizes",
            opts.calculate_folder_sizes,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        let p = v
                            .state
                            .active_window_mut()
                            .dual_pane
                            .active_tab_mut()
                            .pane_mut(which);
                        p.view_options.calculate_folder_sizes =
                            !p.view_options.calculate_folder_sizes;
                        cx.notify();
                    });
                }
            },
        ))
        // Sort column quick pills
        .child(
            div().flex().flex_row().flex_wrap().gap(px(4.)).children(
                [
                    (SortColumn::Name, "Name"),
                    (SortColumn::Size, "Size"),
                    (SortColumn::DateModified, "Date"),
                    (SortColumn::Kind, "Kind"),
                ]
                .into_iter()
                .enumerate()
                .map(|(ix, (col, lbl))| {
                    let active = opts.sort_column == col;
                    let arrow = if active {
                        match opts.sort_direction {
                            SortDirection::Ascending => " ↑",
                            SortDirection::Descending => " ↓",
                        }
                    } else {
                        ""
                    };
                    div()
                        .id(("vo-sort", ix))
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
                            v.state
                                .active_window_mut()
                                .dual_pane
                                .active_tab_mut()
                                .pane_mut(which)
                                .set_sort(col);
                            cx.notify();
                        }))
                        .child(format!("{lbl}{arrow}"))
                }),
            ),
        );

    let inspector_open = view
        .state
        .active_window()
        .dual_pane
        .active_tab()
        .inspector_open;
    let places_collapsed = view.state.active_window().dual_pane.places.collapsed;
    let popover_el = render_popover_panel("view-options-popover", 290.0, palette, content);

    match which {
        SelectedPane::Right => div()
            .absolute()
            .top(px(110.))
            .right(if inspector_open { px(316.) } else { px(20.) })
            .child(popover_el)
            .into_any_element(),
        SelectedPane::Left => {
            let vp_w = f32::from(window.viewport_size().width);
            let left_x = compute_left_view_options_x(vp_w, places_collapsed, inspector_open);
            div()
                .absolute()
                .top(px(110.))
                .left(px(left_x))
                .child(popover_el)
                .into_any_element()
        }
    }
}

pub(crate) fn step_icon_size(current: u16, delta: i16) -> u16 {
    (current as i32 + delta as i32).clamp(28, 96) as u16
}

pub(crate) fn step_text_size(current: u16, delta: i16) -> u16 {
    (current as i32 + delta as i32).clamp(10, 18) as u16
}

pub(crate) fn compute_left_view_options_x(
    viewport_width: f32,
    places_collapsed: bool,
    inspector_open: bool,
) -> f32 {
    let places_w = if places_collapsed { 0.0 } else { 215.0 };
    let insp_w = if inspector_open { 300.0 } else { 0.0 };
    let panes_w = (viewport_width - places_w - insp_w).max(400.0);
    (places_w + panes_w * 0.5 - 306.0).max(places_w + 12.0)
}

pub(crate) fn parse_new_item_permissions(octal_raw: &str) -> Option<FilePermissions> {
    let parsed = u32::from_str_radix(octal_raw.trim(), 8).ok()?;
    if parsed > 0o7777 {
        return None;
    }
    Some(FilePermissions {
        mode: Some(parsed),
        ..FilePermissions::default()
    })
}

impl RootWindowView {
    pub fn execute_raw_command(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cmd = self.state.raw_command.command.trim().to_string();
        if cmd.is_empty() {
            self.state.raw_command.error = Some("Enter a command to send".to_string());
            cx.notify();
            return;
        }
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let cancel = tab.new_child_cancel();
        self.state.raw_command.running = true;
        self.state.raw_command.error = None;
        self.state.raw_command.history.push(cmd.clone());
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move { bridge.remote_raw_command(tab_id, &cmd, &cancel).await },
            |this, res, _, cx| {
                this.state.raw_command.running = false;
                match res {
                    Ok(resp) => {
                        this.state.raw_command.response_open = true;
                        this.state.raw_command.response_text = resp;
                        this.refresh_transcript_entries(cx);
                    }
                    Err(e) => {
                        this.state.raw_command.error = Some(e.to_string());
                    }
                }
            },
        );
    }

    pub fn submit_go_to_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.state.go_to_folder.path_input.trim().to_string();
        let target_pane = self.state.go_to_folder.target_pane;
        let Ok(vfs_path) = VfsPath::parse(&raw) else {
            self.state.go_to_folder.error = Some("Invalid path".to_string());
            cx.notify();
            return;
        };
        self.state.go_to_folder.error = None;
        self.state.go_to_folder.recent_paths.push(raw);
        self.close_active_sheet(window, cx);
        self.navigate_pane_to(target_pane, vfs_path, window, cx);
    }

    pub fn submit_move_files(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let dest = self.state.move_files.destination_dir.trim().to_string();
        let sources = self.state.move_files.source_paths.clone();
        if dest.is_empty() || sources.is_empty() {
            self.state.move_files.error = Some("Destination folder is required".to_string());
            cx.notify();
            return;
        }
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let ep = tab.pane(which).endpoint.clone();
        let cancel = tab.new_child_cancel();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match ep {
                    PaneEndpointKind::Local { .. } => {
                        let dest_dir = PathBuf::from(&dest);
                        for src in sources {
                            let name = src.file_name().unwrap_or("item");
                            let from = PathBuf::from(src.as_str());
                            let to = dest_dir.join(name);
                            bridge.rename_local(&from, &to, &cancel).await?;
                        }
                        Ok(())
                    }
                    PaneEndpointKind::Remote { .. } => {
                        let dest_dir = VfsPath::parse(&dest)?;
                        for src in sources {
                            let name = src.file_name().unwrap_or("item").to_string();
                            bridge
                                .remote_move(tab_id, &src, &dest_dir, &name, &cancel)
                                .await?;
                        }
                        Ok(())
                    }
                }
            },
            move |this, res: rusmit_core::RusmitResult<()>, window, cx| match res {
                Ok(()) => {
                    this.close_active_sheet(window, cx);
                    this.refresh_pane(which, window, cx);
                    this.set_status("Moved item(s)", false);
                }
                Err(e) => {
                    this.state.move_files.error = Some(e.to_string());
                }
            },
        );
    }

    pub fn submit_new_item(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(err) = self.state.new_item.validate() {
            self.state.new_item.error = Some(err.to_string());
            cx.notify();
            return;
        }
        let kind = self.state.new_item.kind;
        let name = self.state.new_item.name.trim().to_string();
        let sym_target = self.state.new_item.symlink_target.trim().to_string();
        let perms = parse_new_item_permissions(&self.state.new_item.permissions_octal);

        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match pane.endpoint {
                    PaneEndpointKind::Local { .. } => {
                        let parent = PathBuf::from(pane.current_path.as_str());
                        match kind {
                            NewItemKind::Folder => {
                                bridge.create_local_folder(&parent, &name, &cancel).await?;
                            }
                            NewItemKind::File => {
                                bridge.create_local_file(&parent, &name, &cancel).await?;
                            }
                            NewItemKind::Symlink => {
                                let link_p = parent.join(&name);
                                let tgt_p = PathBuf::from(&sym_target);
                                bridge
                                    .create_local_symlink(&link_p, &tgt_p, &cancel)
                                    .await?;
                            }
                        }
                        Ok(())
                    }
                    PaneEndpointKind::Remote { .. } => {
                        let target_path = pane.current_path.join(&name)?;
                        match kind {
                            NewItemKind::Folder => {
                                bridge
                                    .remote_mkdir(tab_id, &target_path, perms.as_ref(), &cancel)
                                    .await
                            }
                            NewItemKind::File => {
                                bridge
                                    .remote_create_empty_file(tab_id, &target_path, &cancel)
                                    .await
                            }
                            NewItemKind::Symlink => {
                                let tgt = VfsPath::parse(&sym_target)?;
                                bridge
                                    .remote_create_symlink(tab_id, &target_path, &tgt, &cancel)
                                    .await
                            }
                        }
                    }
                }
            },
            move |this, res: rusmit_core::RusmitResult<()>, window, cx| match res {
                Ok(()) => {
                    this.state.new_item.name.clear();
                    this.state.new_item.error = None;
                    this.close_active_sheet(window, cx);
                    this.refresh_pane(which, window, cx);
                    this.set_status("Created item", false);
                }
                Err(e) => {
                    this.state.new_item.error = Some(e.to_string());
                }
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;

    #[test]
    fn view_options_steppers_popover_offset_and_new_item_permissions() {
        assert_eq!(step_icon_size(28, -8), 28);
        assert_eq!(step_icon_size(48, 8), 56);
        assert_eq!(step_icon_size(92, 8), 96);

        assert_eq!(step_text_size(10, -1), 10);
        assert_eq!(step_text_size(13, 1), 14);
        assert_eq!(step_text_size(18, 5), 18);

        assert_eq!(compute_left_view_options_x(600.0, false, false), 227.0);
        assert_eq!(compute_left_view_options_x(1400.0, true, false), 394.0);
        assert_eq!(compute_left_view_options_x(1400.0, false, true), 351.5);

        assert_eq!(
            parse_new_item_permissions(" 0755 ").and_then(|p| p.mode),
            Some(0o755)
        );
        assert_eq!(parse_new_item_permissions("999"), None);
        assert_eq!(parse_new_item_permissions("10000"), None);
        assert_eq!(parse_new_item_permissions(""), None);
    }
}
