use crate::state::ActiveSheet;
use crate::ui::RootWindowView;
use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use crate::ui::widgets::{
    ButtonVariant, build_hover_tooltip, format_eta_seconds, format_transfer_bytes, render_badge,
    render_button, render_checkbox, render_icon_button, render_modal_overlay, render_popover_panel,
    render_progress_bar,
};
use gpui::{AnyElement, Context, SharedString, Window, div, prelude::*, px};
use rusmit_queue::JobState;
use rusmit_vfs::ConflictMode;
use uuid::Uuid;

pub fn render_activity_popover(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let hud = view.state.activity_hud.clone();
    let jobs = hud.jobs.clone();
    let active = hud.active_count();
    let failed = hud.failed_count();
    let completed = hud.completed_count();
    let finished = hud.finished_count();

    let view_ent_win = cx.entity();
    let view_ent_clear = cx.entity();
    let view_ent_cancel_all = cx.entity();
    let view_ent_err = cx.entity();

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
                        .child("Activity Queue"),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .child(render_badge(
                            format!("{active} active"),
                            palette.accent_soft,
                            palette.accent,
                        ))
                        .when(failed > 0, |d| {
                            d.child(render_badge(
                                format!("{failed} failed"),
                                palette.danger_soft,
                                palette.danger,
                            ))
                        }),
                ),
        )
        .child(
            div()
                .id("hud-jobs-scroll")
                .max_h(px(230.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(5.))
                .when(jobs.is_empty(), |d| {
                    d.child(
                        div()
                            .py(px(14.))
                            .text_center()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child(format!("No active transfers ({completed} completed)")),
                    )
                })
                .children(
                    jobs.iter()
                        .enumerate()
                        .map(|(ix, job)| render_job_row(ix, job, &hud, palette, cx)),
                ),
        )
        .when_some(hud.last_error.clone(), |col, err| {
            col.child(
                div()
                    .p(px(7.))
                    .rounded(px(5.))
                    .bg(palette.danger_soft)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(palette.danger)
                            .truncate()
                            .child(err),
                    )
                    .child(render_button(
                        "hud-err-details",
                        "Details",
                        ButtonVariant::Secondary,
                        false,
                        palette,
                        move |window, cx| {
                            view_ent_err.update(cx, |v, cx| {
                                v.activity_popover_open = false;
                                v.open_sheet(ActiveSheet::GroupError, window, cx);
                            });
                        },
                    )),
            )
        })
        .child(
            div()
                .pt(px(6.))
                .border_t_1()
                .border_color(palette.border_subtle)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .child(render_button(
                    "hud-open-window",
                    "Open Activity Window",
                    ButtonVariant::Secondary,
                    false,
                    palette,
                    move |window, cx| {
                        view_ent_win.update(cx, |v, cx| {
                            v.activity_popover_open = false;
                            v.open_sheet(ActiveSheet::ActivityWindow, window, cx);
                        });
                    },
                ))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .child(render_button(
                            "hud-clear-log",
                            "Clear Log",
                            ButtonVariant::Secondary,
                            finished == 0 && hud.last_error.is_none(),
                            palette,
                            move |window, cx| {
                                view_ent_clear.update(cx, |v, cx| {
                                    v.clear_finished_activity(window, cx);
                                });
                            },
                        ))
                        .child(render_button(
                            "hud-cancel-all",
                            "Cancel All",
                            ButtonVariant::Danger,
                            active == 0,
                            palette,
                            move |_, cx| {
                                view_ent_cancel_all.update(cx, |v, cx| {
                                    v.engine.queue_controller().cancel_all();
                                    v.refresh_queue_snapshot(cx);
                                });
                            },
                        )),
                ),
        );

    div()
        .absolute()
        .top(px(78.))
        .right(px(16.))
        .child(render_popover_panel(
            "activity-hud-popover",
            410.0,
            palette,
            content,
        ))
        .into_any_element()
}

pub fn render_activity_window_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let hud = view.state.activity_hud.clone();
    let act_win = view.state.activity_window.clone();
    let filtered_jobs: Vec<_> = hud
        .jobs
        .iter()
        .filter(|j| {
            if !act_win.show_completed && j.state == JobState::Completed {
                return false;
            }
            if let Some(st) = act_win.filter_state {
                return j.state == st;
            }
            true
        })
        .cloned()
        .collect();

    let view_ent_close = cx.entity();
    let view_ent_run = cx.entity();
    let view_ent_clear = cx.entity();
    let view_ent_cancel = cx.entity();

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
                .child(
                    div().flex().items_center().gap(px(6.)).children(
                        [
                            (None, "All"),
                            (Some(JobState::Running), "Running"),
                            (Some(JobState::Paused), "Paused"),
                            (Some(JobState::Failed), "Failed"),
                            (Some(JobState::Completed), "Completed"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(ix, (st, lbl))| {
                            let active = act_win.filter_state == st;
                            div()
                                .id(("act-flt", ix))
                                .px(px(8.))
                                .py(px(3.))
                                .rounded(px(10.))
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
                                    v.state.activity_window.filter_state = st;
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                    ),
                )
                .child(render_checkbox(
                    "act-show-completed",
                    "Show Completed",
                    act_win.show_completed,
                    palette,
                    {
                        let view_ent = cx.entity();
                        move |_, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.state.activity_window.show_completed =
                                    !v.state.activity_window.show_completed;
                                cx.notify();
                            });
                        }
                    },
                )),
        )
        .child(
            div()
                .id("act-win-list")
                .min_h(px(260.))
                .max_h(px(360.))
                .overflow_y_scroll()
                .p(px(6.))
                .rounded(px(6.))
                .bg(palette.surface_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(6.))
                .when(filtered_jobs.is_empty(), |d| {
                    d.child(
                        div()
                            .p(px(20.))
                            .text_center()
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child("No jobs match the current filter"),
                    )
                })
                .children(
                    filtered_jobs
                        .iter()
                        .enumerate()
                        .map(|(ix, job)| render_job_row(ix, job, &hud, palette, cx)),
                ),
        );

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "act-run-pending",
            "Run Pending",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_run.update(cx, |v, cx| v.run_queue_transfers(window, cx));
            },
        ))
        .child(render_button(
            "act-clear-log",
            "Clear Log",
            ButtonVariant::Secondary,
            hud.finished_count() == 0 && hud.last_error.is_none(),
            palette,
            move |window, cx| {
                view_ent_clear.update(cx, |v, cx| v.clear_finished_activity(window, cx));
            },
        ))
        .child(render_button(
            "act-cancel-all",
            "Cancel All",
            ButtonVariant::Danger,
            hud.active_count() == 0,
            palette,
            move |_, cx| {
                view_ent_cancel.update(cx, |v, cx| {
                    v.engine.queue_controller().cancel_all();
                    v.refresh_queue_snapshot(cx);
                });
            },
        ))
        .child(render_button(
            "act-close",
            "Close",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ));

    render_modal_overlay(
        "activity-window-modal",
        "Activity Queue",
        660.0,
        540.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_group_error_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.group_error.clone();
    let view_ent_clear = cx.entity();
    let view_ent_close = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(8.))
        .when(model.entries.is_empty(), |d| {
            d.child(
                div()
                    .p(px(16.))
                    .text_xs()
                    .text_color(palette.text_muted)
                    .child("No transfer errors recorded."),
            )
        })
        .children(model.entries.iter().enumerate().map(|(ix, entry)| {
            div()
                .id(("grp-err-row", ix))
                .p(px(8.))
                .rounded(px(6.))
                .bg(palette.danger_soft)
                .border_1()
                .border_color(palette.danger.opacity(0.3))
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(entry.item_path.clone()),
                        )
                        .child(render_badge(
                            if entry.retryable {
                                "Retryable"
                            } else {
                                "Fatal"
                            },
                            palette.badge_bg,
                            palette.text_secondary,
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.danger)
                        .child(entry.error_message.clone()),
                )
        }));

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "ge-clear",
            "Clear All",
            ButtonVariant::Secondary,
            model.entries.is_empty(),
            palette,
            move |window, cx| {
                view_ent_clear.update(cx, |v, cx| {
                    v.state.group_error.clear();
                    v.close_active_sheet(window, cx);
                });
            },
        ))
        .child(render_button(
            "ge-close",
            "Close",
            ButtonVariant::Primary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ));

    let title = if model.title.is_empty() {
        "Transfer Errors".to_string()
    } else {
        model.title.clone()
    };

    render_modal_overlay(
        "group-error-modal",
        title,
        520.0,
        440.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_conflict_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.conflict_prompt.clone();
    let view_ent_stop = cx.entity();

    let resolve_btn = |id: &'static str,
                       label: &'static str,
                       mode: ConflictMode,
                       variant: ButtonVariant| {
        let view_ent = cx.entity();
        render_button(id, label, variant, false, palette, move |window, cx| {
            view_ent.update(cx, |v, cx| {
                let apply_to_all = v.state.conflict_prompt.apply_to_all;
                let resolved = v.state.conflict_prompt.resolve(
                    mode,
                    apply_to_all,
                    &mut v.state.preferences.default_conflict_mode,
                );
                v.close_active_sheet(window, cx);
                if let Some(resolved) = resolved {
                    if resolved.apply_to_all {
                        v.sync_preferences_to_engine();
                    }
                    let tab = v.state.active_window().dual_pane.active_tab();
                    let tab_id = tab.id;
                    let cancel = tab.new_child_cancel();
                    let bridge = v.engine.clone();
                    v.spawn_transfer_with_live_progress(
                        window,
                        cx,
                        async move {
                            let resumed = bridge
                                .resume_resolved_conflict_transfer(tab_id, &resolved)
                                .await?;
                            let report = if resumed.is_some() {
                                Some(bridge.run_pending_transfers(&cancel).await?)
                            } else {
                                None
                            };
                            let jobs = bridge.queue_jobs_snapshot().await;
                            let errs = bridge.queue_job_errors_snapshot().await;
                            Ok::<_, rusmit_core::RusmitError>((report, jobs, errs))
                        },
                        move |this, res, window, cx| match res {
                            Ok((report, jobs, errs)) => {
                                this.state.activity_hud.jobs = jobs;
                                this.state.activity_hud.job_errors = errs;
                                this.refresh_queue_snapshot(cx);
                                this.refresh_transcript_entries(cx);
                                this.refresh_active_tab_panes(window, cx);
                                if let Some(rep) = report {
                                    this.set_status(
                                        format!(
                                            "Conflict resolved ({mode:?}): {} completed, {} failed",
                                            rep.completed, rep.failed
                                        ),
                                        rep.failed > 0,
                                    );
                                } else {
                                    this.set_status(format!("Conflict resolved: {mode:?}"), false);
                                }
                            }
                            Err(e) => {
                                this.set_status(format!("Conflict resolution failed: {e}"), true);
                            }
                        },
                    );
                } else {
                    v.set_status(format!("Conflict resolved: {mode:?}"), false);
                }
            });
        })
    };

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
                .child(render_icon(IconKind::Warning, 24.0, palette.warning))
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(palette.text_primary)
                        .child(format!(
                            "An item already exists at '{}'",
                            model.target_path.as_str()
                        )),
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
                .child(format!(
                    "Source size: {}",
                    model
                        .source_size
                        .map(|s| format!("{s} bytes"))
                        .unwrap_or_else(|| "Unknown".to_string())
                ))
                .child(format!(
                    "Destination size: {}",
                    model
                        .dest_size
                        .map(|s| format!("{s} bytes"))
                        .unwrap_or_else(|| "Unknown".to_string())
                )),
        )
        .child(render_checkbox(
            "conf-apply-all",
            "Apply to All Remaining Conflicts",
            model.apply_to_all,
            palette,
            {
                let view_ent = cx.entity();
                move |_, cx| {
                    view_ent.update(cx, |v, cx| {
                        v.state.conflict_prompt.apply_to_all =
                            !v.state.conflict_prompt.apply_to_all;
                        cx.notify();
                    });
                }
            },
        ));

    let footer = div()
        .flex()
        .flex_wrap()
        .gap(px(6.))
        .child(render_button(
            "conf-stop",
            "Stop",
            ButtonVariant::Danger,
            false,
            palette,
            move |window, cx| {
                view_ent_stop.update(cx, |v, cx| {
                    v.state.conflict_prompt.stop_all();
                    v.close_active_sheet(window, cx);
                    v.set_status("Transfer stopped at conflict", false);
                });
            },
        ))
        .child(resolve_btn(
            "conf-skip",
            "Skip",
            ConflictMode::Skip,
            ButtonVariant::Secondary,
        ))
        .child(resolve_btn(
            "conf-keep",
            "Keep Both",
            ConflictMode::KeepBoth,
            ButtonVariant::Secondary,
        ))
        .child(resolve_btn(
            "conf-resume",
            "Resume",
            ConflictMode::Resume,
            ButtonVariant::Secondary,
        ))
        .child(resolve_btn(
            "conf-replace",
            "Replace",
            ConflictMode::Overwrite,
            ButtonVariant::Primary,
        ));

    render_modal_overlay(
        "conflict-sheet-modal",
        "File Conflict",
        540.0,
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

fn render_job_row(
    ix: usize,
    job: &rusmit_queue::TransferJob,
    hud: &crate::state::ActivityQueueHudModel,
    palette: ThemePalette,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let job_id: Uuid = job.id;
    let paused = hud.is_paused(job_id);
    let is_terminal = job.state.is_terminal();
    let job_err = hud.job_errors.get(&job_id).cloned();
    let byte_prog = hud.job_progress.get(&job_id).copied().unwrap_or_default();
    let view_ent_pause = cx.entity();
    let view_ent_cancel = cx.entity();
    let view_ent_remove = cx.entity();

    let state_color = match job.state {
        JobState::Completed => palette.success,
        JobState::Failed => palette.danger,
        JobState::Paused => palette.warning,
        JobState::Cancelled => palette.text_muted,
        _ => palette.accent,
    };

    let src_name = job
        .source_path
        .file_name()
        .unwrap_or(job.source_path.as_str());
    let tip_title: SharedString = src_name.to_string().into();
    let tip_paths: SharedString = format!(
        "{} → {}",
        job.source_path.as_str(),
        job.destination_path.as_str()
    )
    .into();

    let bar_fraction = match job.state {
        JobState::Completed => Some(1.0),
        JobState::Queued => Some(0.0),
        _ => byte_prog.fraction(),
    };
    let telemetry_text = match job.state {
        JobState::Queued => "Queued".to_string(),
        JobState::AcquiringConnection => "Connecting…".to_string(),
        JobState::Completed => match byte_prog.total_bytes {
            Some(tb) if tb > 0 => format!("{} transferred (100%)", format_transfer_bytes(tb)),
            _ if byte_prog.bytes_transferred > 0 => format!(
                "{} transferred",
                format_transfer_bytes(byte_prog.bytes_transferred)
            ),
            _ => "Completed".to_string(),
        },
        JobState::Failed => "Failed".to_string(),
        JobState::Cancelled => "Cancelled".to_string(),
        JobState::Running | JobState::Paused => {
            let done_s = format_transfer_bytes(byte_prog.bytes_transferred);
            let mut parts = Vec::new();
            if let Some(tb) = byte_prog.total_bytes {
                let pct = if tb == 0 {
                    100
                } else {
                    ((byte_prog.bytes_transferred as f64 * 100.0 / tb as f64).clamp(0.0, 100.0))
                        as u8
                };
                parts.push(format!("{done_s} / {} ({pct}%)", format_transfer_bytes(tb)));
                if job.state == JobState::Running && byte_prog.bytes_per_second > 0 {
                    parts.push(format!(
                        "{}/s",
                        format_transfer_bytes(byte_prog.bytes_per_second)
                    ));
                    let rem = tb.saturating_sub(byte_prog.bytes_transferred);
                    if let Some(eta) = format_eta_seconds(rem, byte_prog.bytes_per_second) {
                        parts.push(eta);
                    }
                }
            } else {
                parts.push(done_s);
                if job.state == JobState::Running && byte_prog.bytes_per_second > 0 {
                    parts.push(format!(
                        "{}/s",
                        format_transfer_bytes(byte_prog.bytes_per_second)
                    ));
                }
            }
            if job.state == JobState::Paused {
                parts.push("Paused".to_string());
            }
            parts.join(" • ")
        }
    };

    div()
        .id(("job-row", ix))
        .p(px(8.))
        .rounded(px(6.))
        .bg(palette.surface_alt_bg)
        .border_1()
        .border_color(palette.border_subtle)
        .flex()
        .flex_col()
        .gap(px(5.))
        .tooltip(move |_, cx| {
            build_hover_tooltip(tip_title.clone(), Some(tip_paths.clone()), palette, cx)
        })
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(palette.text_primary)
                        .truncate()
                        .child(format!("{src_name} → {}", job.destination_path.as_str())),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .flex_none()
                        .gap(px(4.))
                        .child(render_badge(
                            format!("{:?}", job.state),
                            state_color.opacity(0.15),
                            state_color,
                        ))
                        .when(is_terminal, |row| {
                            row.child(render_icon_button(
                                ("job-rm", ix),
                                IconKind::Close,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent_remove.update(cx, |v, cx| {
                                        v.remove_activity_job(job_id, window, cx);
                                    });
                                },
                            ))
                        }),
                ),
        )
        .when(
            !matches!(job.state, JobState::Cancelled | JobState::Failed),
            |col| {
                col.child(render_progress_bar(
                    bar_fraction,
                    state_color,
                    palette.badge_bg,
                    5.0,
                ))
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_secondary)
                        .child(telemetry_text.clone()),
                )
            },
        )
        .when_some(job_err, |col, err_msg| {
            col.child(
                div()
                    .w_full()
                    .min_w_0()
                    .text_xs()
                    .text_color(palette.danger)
                    .truncate()
                    .child(err_msg),
            )
        })
        .when(!is_terminal, |col| {
            col.child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(6.))
                    .child(render_button(
                        ("job-pause", ix),
                        if paused { "Resume" } else { "Pause" },
                        ButtonVariant::Secondary,
                        false,
                        palette,
                        move |_, cx| {
                            view_ent_pause.update(cx, |v, cx| {
                                if paused {
                                    let _ = v.engine.queue_controller().resume_job(job_id);
                                    v.state
                                        .activity_hud
                                        .paused_job_ids
                                        .retain(|&id| id != job_id);
                                } else {
                                    let _ = v.engine.queue_controller().pause_job(job_id);
                                    if !v.state.activity_hud.paused_job_ids.contains(&job_id) {
                                        v.state.activity_hud.paused_job_ids.push(job_id);
                                    }
                                }
                                v.refresh_queue_snapshot(cx);
                            });
                        },
                    ))
                    .child(render_button(
                        ("job-cancel", ix),
                        "Cancel",
                        ButtonVariant::Danger,
                        false,
                        palette,
                        move |_, cx| {
                            view_ent_cancel.update(cx, |v, cx| {
                                let _ = v.engine.queue_controller().cancel_job(job_id);
                                v.refresh_queue_snapshot(cx);
                            });
                        },
                    )),
            )
        })
        .into_any_element()
}
