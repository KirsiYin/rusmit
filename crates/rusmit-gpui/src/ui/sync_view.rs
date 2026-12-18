use crate::state::{PaneEndpointKind, SyncEndpointRole};
use crate::ui::RootWindowView;
use crate::ui::theme::ThemePalette;
use crate::ui::widgets::{
    ButtonVariant, render_badge, render_button, render_checkbox, render_field_row,
    render_modal_overlay,
};
use gpui::{AnyElement, ClipboardItem, Context, Window, div, prelude::*, px};
use rusmit_sync::{ComparisonCriterion, SyncAction, SyncDirection, SyncEndpoint};
use rusmit_vfs::VfsPath;
use std::path::PathBuf;

pub fn render_sync_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.sync_sheet.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_sim = cx.entity();
    let view_ent_exec = cx.entity();
    let view_ent_export = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        // Direction selector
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
                        .child("SYNC DIRECTION"),
                )
                .child(
                    div().flex().flex_row().flex_wrap().gap(px(6.)).children(
                        [
                            (SyncDirection::LocalToRemote, "Local → Remote"),
                            (SyncDirection::RemoteToLocal, "Remote → Local"),
                            (SyncDirection::RemoteToRemote, "Remote → Remote"),
                            (SyncDirection::Bidirectional, "Bidirectional"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(ix, (dir, lbl))| {
                            let active = model.options.direction == dir;
                            div()
                                .id(("sync-dir", ix))
                                .px(px(9.))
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
                                    let (left_root, left_label, right_root, right_label) = {
                                        let tab = v.state.active_window().dual_pane.active_tab();
                                        (
                                            tab.left_pane.current_path.as_str().to_string(),
                                            tab.left_pane.endpoint.label(),
                                            tab.right_pane.current_path.as_str().to_string(),
                                            tab.right_pane.endpoint.label(),
                                        )
                                    };
                                    v.state.sync_sheet.set_direction(
                                        dir,
                                        &left_root,
                                        &left_label,
                                        &right_root,
                                        &right_label,
                                    );
                                    v.focus_handle.focus(window, cx);
                                    v.sync_inputs_from_state(window, cx);
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                    ),
                ),
        )
        .child(render_field_row(
            format!("Source ({})", model.source_label),
            palette,
            view.inputs.sync_source_root.clone(),
        ))
        .child(render_field_row(
            format!("Destination ({})", model.dest_label),
            palette,
            view.inputs.sync_dest_root.clone(),
        ))
        // Criterion + Time Offset + Rules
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
                        .w_full()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .child("Compare by:"),
                                )
                                .children(
                                    [
                                        (ComparisonCriterion::ModTime, "Mod Date"),
                                        (ComparisonCriterion::Size, "File Size"),
                                        (ComparisonCriterion::Checksum, "Checksum"),
                                    ]
                                    .into_iter()
                                    .enumerate()
                                    .map(
                                        |(ix, (crit, lbl))| {
                                            let active = model.options.criterion == crit;
                                            div()
                                                .id(("sync-crit", ix))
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
                                                    v.state.sync_sheet.options.criterion = crit;
                                                    cx.notify();
                                                }))
                                                .child(lbl)
                                        },
                                    ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.))
                                .child(
                                    div()
                                        .flex_none()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .child("Offset (s):"),
                                )
                                .child(
                                    div()
                                        .w(px(76.))
                                        .flex()
                                        .items_center()
                                        .child(view.inputs.sync_time_offset.clone()),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(14.))
                        .child(render_checkbox(
                            "sync-del-orphans",
                            "Delete Orphaned Files",
                            model.options.delete_orphaned,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let b = &mut v.state.sync_sheet.options.delete_orphaned;
                                        *b = !*b;
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_checkbox(
                            "sync-follow-links",
                            "Follow Symlinks",
                            model.options.follow_symlinks,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let b = &mut v.state.sync_sheet.options.follow_symlinks;
                                        *b = !*b;
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_checkbox(
                            "sync-apply-rules",
                            "Apply Skip Rules",
                            !model.options.skip_rules.is_empty(),
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        if v.state.sync_sheet.options.skip_rules.is_empty() {
                                            v.state.sync_sheet.options.skip_rules =
                                                v.state.preferences.skip_rules.clone();
                                        } else {
                                            v.state.sync_sheet.options.skip_rules.clear();
                                        }
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        // Dry-run Plan / Results preview
        .when_some(model.preview_plan.clone(), |col, plan| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.surface_bg)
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
                                    .text_color(palette.text_primary)
                                    .child(format!(
                                        "{} ({} actions)",
                                        if model.is_simulated {
                                            "Simulated Plan"
                                        } else {
                                            "Sync Plan"
                                        },
                                        plan.actions.len()
                                    )),
                            )
                            .child(render_button(
                                "sync-export-report",
                                "Copy Markdown Report",
                                ButtonVariant::Secondary,
                                false,
                                palette,
                                move |_, cx| {
                                    view_ent_export.update(cx, |v, cx| {
                                        let md = v.state.sync_sheet.export_report_markdown();
                                        cx.write_to_clipboard(ClipboardItem::new_string(md));
                                        v.set_status("Copied sync report to clipboard", false);
                                    });
                                },
                            )),
                    )
                    .child(
                        div()
                            .id("sync-plan-scroll")
                            .max_h(px(180.))
                            .w_full()
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .gap(px(3.))
                            .children(plan.actions.into_iter().enumerate().map(|(ix, act)| {
                                let (badge, color, desc) = match act {
                                    SyncAction::Transfer {
                                        source,
                                        destination,
                                        size_bytes,
                                    } => (
                                        "COPY",
                                        palette.accent,
                                        format!(
                                            "{} → {} ({size_bytes} B)",
                                            source.as_str(),
                                            destination.as_str()
                                        ),
                                    ),
                                    SyncAction::DeleteOrphan { target } => {
                                        ("DELETE", palette.danger, target.as_str().to_string())
                                    }
                                    SyncAction::Skip { path, reason } => (
                                        "SKIP",
                                        palette.text_muted,
                                        format!("{} ({reason})", path.as_str()),
                                    ),
                                };
                                div()
                                    .id(("sync-act", ix))
                                    .px(px(6.))
                                    .py(px(3.))
                                    .rounded(px(4.))
                                    .bg(palette.surface_alt_bg)
                                    .flex()
                                    .items_center()
                                    .gap(px(6.))
                                    .child(render_badge(badge, color.opacity(0.15), color))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .text_color(palette.text_primary)
                                            .truncate()
                                            .child(desc),
                                    )
                            })),
                    ),
            )
        })
        .when_some(model.last_report.clone(), |col, rep| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.success_soft)
                    .text_xs()
                    .text_color(palette.success)
                    .child(format!(
                        "Completed: {} transferred, {} deleted, {} skipped ({} bytes)",
                        rep.transferred_count,
                        rep.deleted_count,
                        rep.skipped_count,
                        rep.bytes_transferred
                    )),
            )
        })
        .when(!model.errors.is_empty(), |col| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.danger_soft)
                    .text_xs()
                    .text_color(palette.danger)
                    .child(model.errors.join(" | ")),
            )
        });

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "sync-cancel",
            "Close",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "sync-simulate",
            "Simulate",
            ButtonVariant::Secondary,
            model.running,
            palette,
            move |window, cx| {
                view_ent_sim.update(cx, |v, cx| v.run_sync_sheet(true, window, cx));
            },
        ))
        .child(render_button(
            "sync-execute",
            if model.running {
                "Syncing…"
            } else {
                "Sync Files"
            },
            ButtonVariant::Primary,
            model.running,
            palette,
            move |window, cx| {
                view_ent_exec.update(cx, |v, cx| v.run_sync_sheet(false, window, cx));
            },
        ));

    render_modal_overlay(
        "sync-sheet-modal",
        "Synchronize Folders",
        680.0,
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

impl RootWindowView {
    pub fn prepare_sync_sheet_from_tab(&mut self) {
        let (left_label, right_label, left_root, right_root) = {
            let tab = self.state.active_window().dual_pane.active_tab();
            (
                tab.left_pane.endpoint.label(),
                tab.right_pane.endpoint.label(),
                tab.left_pane.current_path.as_str().to_string(),
                tab.right_pane.current_path.as_str().to_string(),
            )
        };
        let rules = if self.state.preferences.rules_enabled {
            Some(self.state.preferences.skip_rules.clone())
        } else {
            None
        };
        let sync = &mut self.state.sync_sheet;
        let dir = sync.options.direction;
        sync.set_direction(dir, &left_root, &left_label, &right_root, &right_label);
        if let Some(r) = rules {
            sync.options.skip_rules = r;
        }
    }

    pub fn run_sync_sheet(&mut self, dry_run: bool, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab().clone();
        let tab_id = tab.id;
        let cancel = tab.new_child_cancel();
        let mut opts = self.state.sync_sheet.options.clone();
        opts.dry_run = dry_run;

        let src_root = self.state.sync_sheet.source_root.clone();
        let dst_root = self.state.sync_sheet.dest_root.clone();
        let (src_role, dst_role) = self.state.sync_sheet.effective_endpoint_order();
        let src_pane_ep = match src_role {
            SyncEndpointRole::Left => tab.left_pane.endpoint.clone(),
            SyncEndpointRole::Right => tab.right_pane.endpoint.clone(),
        };
        let dst_pane_ep = match dst_role {
            SyncEndpointRole::Left => tab.left_pane.endpoint.clone(),
            SyncEndpointRole::Right => tab.right_pane.endpoint.clone(),
        };

        self.state.sync_sheet.running = true;
        self.state.sync_sheet.errors.clear();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                let src_ep = match src_pane_ep {
                    PaneEndpointKind::Local { .. } => SyncEndpoint::local(PathBuf::from(&src_root)),
                    PaneEndpointKind::Remote { .. } => {
                        let conn = bridge.get_tab_connection(tab_id).await?;
                        SyncEndpoint::remote(conn, VfsPath::parse(&src_root)?)
                    }
                };
                let dst_ep = match dst_pane_ep {
                    PaneEndpointKind::Local { .. } => SyncEndpoint::local(PathBuf::from(&dst_root)),
                    PaneEndpointKind::Remote { .. } => {
                        let conn = bridge.get_tab_connection(tab_id).await?;
                        SyncEndpoint::remote(conn, VfsPath::parse(&dst_root)?)
                    }
                };
                if dry_run {
                    let plan = bridge
                        .plan_sync_endpoints(&src_ep, &dst_ep, &opts, &cancel)
                        .await?;
                    Ok::<_, rusmit_core::RusmitError>((plan, None))
                } else {
                    let (plan, report) = bridge
                        .execute_sync_endpoints(&src_ep, &dst_ep, &opts, &cancel)
                        .await?;
                    Ok((plan, Some(report)))
                }
            },
            move |this, res, window, cx| {
                this.state.sync_sheet.running = false;
                match res {
                    Ok((plan, report)) => {
                        this.state.sync_sheet.is_simulated = dry_run;
                        this.state.sync_sheet.preview_plan = Some(plan);
                        this.state.sync_sheet.last_report = report;
                        if !dry_run {
                            this.refresh_active_tab_panes(window, cx);
                        }
                    }
                    Err(e) => {
                        this.state.sync_sheet.errors.push(e.to_string());
                    }
                }
            },
        );
    }
}
