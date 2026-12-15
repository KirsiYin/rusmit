use crate::state::{AddTextPlacement, BatchRenameMode, PaneEndpointKind, PaneState};
use crate::ui::RootWindowView;
use crate::ui::theme::ThemePalette;
use crate::ui::widgets::{
    ButtonVariant, render_button, render_checkbox, render_field_row, render_modal_overlay,
};
use gpui::{AnyElement, Context, Window, div, prelude::*, px};
use std::path::PathBuf;

pub fn render_batch_rename_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let model = view.state.batch_rename.clone();
    let view_ent_cancel = cx.entity();
    let view_ent_apply = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(10.))
        // Mode tabs
        .child(
            div().flex().flex_row().flex_wrap().gap(px(5.)).children(
                [
                    (BatchRenameMode::ReplaceText, "Replace Text"),
                    (BatchRenameMode::AddText, "Add Text"),
                    (BatchRenameMode::FormatNameAndIndex, "Name + Index"),
                    (BatchRenameMode::FormatNameAndCounter, "Name + Counter"),
                    (BatchRenameMode::FormatNameAndDate, "Name + Date"),
                    (BatchRenameMode::RegexReplace, "Regex"),
                ]
                .into_iter()
                .enumerate()
                .map(|(ix, (m, lbl))| {
                    let active = model.mode == m;
                    div()
                        .id(("br-mode", ix))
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
                        .on_click(cx.listener(move |v, _, _, cx| {
                            v.state.batch_rename.mode = m;
                            v.state.batch_rename.use_regex = m == BatchRenameMode::RegexReplace;
                            v.state.batch_rename.recompute_preview();
                            cx.notify();
                        }))
                        .child(lbl)
                }),
            ),
        )
        // Mode-specific fields
        .when(
            matches!(
                model.mode,
                BatchRenameMode::ReplaceText | BatchRenameMode::RegexReplace
            ),
            |col| {
                col.child(render_field_row(
                    "Find",
                    palette,
                    view.inputs.br_find.clone(),
                ))
                .child(render_field_row(
                    "Replace With",
                    palette,
                    view.inputs.br_replace.clone(),
                ))
                .child(render_checkbox(
                    "br-match-case",
                    "Match Case",
                    model.match_case,
                    palette,
                    {
                        let view_ent = cx.entity();
                        move |_, cx| {
                            view_ent.update(cx, |v, cx| {
                                v.state.batch_rename.match_case = !v.state.batch_rename.match_case;
                                v.state.batch_rename.recompute_preview();
                                cx.notify();
                            });
                        }
                    },
                ))
            },
        )
        .when(model.mode == BatchRenameMode::AddText, |col| {
            col.child(render_field_row(
                "Text to Add",
                palette,
                view.inputs.br_add_text.clone(),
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
                            .child("Placement"),
                    )
                    .children(
                        [
                            (AddTextPlacement::BeforeName, "Before Name"),
                            (AddTextPlacement::AfterName, "After Name"),
                        ]
                        .into_iter()
                        .enumerate()
                        .map(|(ix, (pl, lbl))| {
                            let active = model.add_placement == pl;
                            div()
                                .id(("br-add-pl", ix))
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
                                    v.state.batch_rename.add_placement = pl;
                                    v.state.batch_rename.recompute_preview();
                                    cx.notify();
                                }))
                                .child(lbl)
                        }),
                    ),
            )
        })
        .when(
            matches!(
                model.mode,
                BatchRenameMode::FormatNameAndIndex
                    | BatchRenameMode::FormatNameAndCounter
                    | BatchRenameMode::FormatNameAndDate
            ),
            |col| {
                col.child(render_field_row(
                    "Base Name",
                    palette,
                    view.inputs.br_format_base.clone(),
                ))
                .when(model.mode != BatchRenameMode::FormatNameAndDate, |d| {
                    d.child(render_field_row(
                        "Start Index",
                        palette,
                        view.inputs.br_start_index.clone(),
                    ))
                })
                .when(model.mode == BatchRenameMode::FormatNameAndCounter, |d| {
                    d.child(render_field_row(
                        "Zero Pad Width",
                        palette,
                        view.inputs.br_zero_pad.clone(),
                    ))
                })
                .when(model.mode == BatchRenameMode::FormatNameAndDate, |d| {
                    d.child(render_field_row(
                        "Date Format",
                        palette,
                        view.inputs.br_date_format.clone(),
                    ))
                })
            },
        )
        .when_some(model.regex_error.clone(), |col, err| {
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
        // Live Before / After preview table
        .child(
            div()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(palette.text_secondary)
                .child(format!(
                    "LIVE PREVIEW ({} ITEMS)",
                    model.preview_names.len()
                )),
        )
        .child(
            div()
                .id("br-preview-scroll")
                .w_full()
                .max_h(px(210.))
                .overflow_y_scroll()
                .p(px(6.))
                .rounded(px(6.))
                .bg(palette.surface_bg)
                .border_1()
                .border_color(palette.border_subtle)
                .flex()
                .flex_col()
                .gap(px(4.))
                .when(model.preview_names.is_empty(), |d| {
                    d.child(
                        div()
                            .p(px(12.))
                            .text_xs()
                            .text_color(palette.text_muted)
                            .child("Select files in the active pane first."),
                    )
                })
                .children(
                    model
                        .preview_names
                        .iter()
                        .enumerate()
                        .map(|(ix, (old_n, new_n))| {
                            let changed = old_n != new_n;
                            div()
                                .id(("br-prev-row", ix))
                                .px(px(8.))
                                .py(px(4.))
                                .rounded(px(4.))
                                .bg(palette.surface_alt_bg)
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(palette.text_secondary)
                                        .truncate()
                                        .child(old_n.clone()),
                                )
                                .child(
                                    div()
                                        .flex_none()
                                        .text_xs()
                                        .text_color(palette.text_muted)
                                        .child("→"),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .font_weight(if changed {
                                            gpui::FontWeight::SEMIBOLD
                                        } else {
                                            gpui::FontWeight::NORMAL
                                        })
                                        .text_color(if changed {
                                            palette.accent
                                        } else {
                                            palette.text_muted
                                        })
                                        .truncate()
                                        .child(new_n.clone()),
                                )
                        }),
                ),
        );

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "br-cancel",
            "Cancel",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_cancel.update(cx, |v, cx| v.close_active_sheet(window, cx));
            },
        ))
        .child(render_button(
            "br-apply",
            "Rename",
            ButtonVariant::Primary,
            model.preview_names.is_empty() || model.regex_error.is_some(),
            palette,
            move |window, cx| {
                view_ent_apply.update(cx, |v, cx| v.apply_batch_rename(window, cx));
            },
        ));

    render_modal_overlay(
        "batch-rename-modal",
        "Batch Rename",
        600.0,
        580.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.close_active_sheet(window, cx))
        },
        body,
        footer,
    )
}

pub(crate) fn collect_batch_rename_source_names(pane: &PaneState) -> Vec<String> {
    let mut names: Vec<String> = pane
        .selected_paths
        .iter()
        .filter_map(|p| p.file_name().map(ToOwned::to_owned))
        .collect();
    if names.is_empty() {
        names = pane
            .visible_nodes()
            .into_iter()
            .map(|n| n.name.clone())
            .collect();
    }
    names
}

impl RootWindowView {
    pub fn prepare_batch_rename_from_selection(&mut self) {
        let pane = self
            .state
            .active_window()
            .dual_pane
            .active_tab()
            .focused_pane();
        let names = collect_batch_rename_source_names(pane);
        self.state.batch_rename.source_names = names;
        self.state.batch_rename.recompute_preview();
    }

    pub fn apply_batch_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let model = self.state.batch_rename.clone();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match pane.endpoint {
                    PaneEndpointKind::Local { .. } => {
                        let dir = PathBuf::from(pane.current_path.as_str());
                        bridge.batch_rename_local(&dir, &model, &cancel).await
                    }
                    PaneEndpointKind::Remote { .. } => {
                        bridge
                            .batch_rename_remote(tab_id, &pane.current_path, &model, &cancel)
                            .await
                    }
                }
            },
            move |this, res, window, cx| match res {
                Ok(count) => {
                    this.close_active_sheet(window, cx);
                    this.refresh_pane(which, window, cx);
                    this.set_status(format!("Renamed {count} item(s)"), false);
                }
                Err(e) => {
                    this.state.batch_rename.regex_error = Some(e.to_string());
                }
            },
        );
    }
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;
    use rusmit_vfs::{NodeKind, VfsNode, VfsPath};

    #[test]
    fn collect_batch_rename_source_names_selection_vs_visible_fallback() {
        let mut pane = PaneState::default();
        pane.set_nodes(vec![
            VfsNode::new(
                ".hidden",
                VfsPath::parse("/.hidden").expect("h"),
                NodeKind::File,
                1,
            ),
            VfsNode::new(
                "alpha.txt",
                VfsPath::parse("/alpha.txt").expect("a"),
                NodeKind::File,
                2,
            ),
            VfsNode::new(
                "beta.txt",
                VfsPath::parse("/beta.txt").expect("b"),
                NodeKind::File,
                3,
            ),
        ]);
        assert_eq!(
            collect_batch_rename_source_names(&pane),
            vec!["alpha.txt".to_string(), "beta.txt".to_string()]
        );

        pane.show_hidden = true;
        assert_eq!(collect_batch_rename_source_names(&pane).len(), 3);

        pane.selected_paths = vec![VfsPath::root(), VfsPath::parse("/beta.txt").expect("b")];
        assert_eq!(
            collect_batch_rename_source_names(&pane),
            vec!["beta.txt".to_string()]
        );
    }
}
