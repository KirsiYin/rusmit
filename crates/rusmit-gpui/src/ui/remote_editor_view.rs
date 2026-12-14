use crate::state::{
    ActiveSheet, CloseEditorGuard, PaneEndpointKind, QuickLookPreviewKind, SelectedPane,
};
use crate::ui::theme::{render_icon, IconKind, ThemePalette};
use crate::ui::widgets::{
    render_badge, render_button, render_checkbox, render_dropdown_select, render_modal_overlay,
    ButtonVariant, DropdownOption,
};
use crate::ui::RootWindowView;
use gpui::{div, img, prelude::*, px, AnyElement, Context, Image, ImageFormat, Window};
use rusmit_vfs::VfsNode;
use std::path::PathBuf;
use std::sync::Arc;

pub fn render_remote_editor_sheet(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let ed = view.state.remote_editor.clone();
    let enc_open = view.active_dropdown.as_deref() == Some("editor_encoding");
    let enc_options: Vec<DropdownOption> = ed
        .available_encodings
        .iter()
        .map(|e| DropdownOption {
            id: e.clone(),
            label: e.clone(),
        })
        .collect();

    let view_ent_save = cx.entity();
    let view_ent_close = cx.entity();
    let view_ent_dd = cx.entity();
    let view_ent_sel = cx.entity();
    let view_ent_guard_cancel = cx.entity();
    let view_ent_guard_discard = cx.entity();
    let view_ent_guard_save = cx.entity();

    let body = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(8.))
        // Editor Header Controls (Encoding, Syntax, Line Numbers, Word Wrap, Dirty badge)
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
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(render_badge(
                            format!("{:?}", ed.syntax),
                            palette.accent_soft,
                            palette.accent,
                        ))
                        .when(ed.dirty, |d| {
                            d.child(render_badge(
                                "Unsaved Changes",
                                palette.warning_soft,
                                palette.warning,
                            ))
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(palette.text_muted)
                                .truncate()
                                .child(ed.remote_path.as_str().to_string()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(render_dropdown_select(
                            "ed-encoding-dd",
                            ed.encoding.clone(),
                            enc_open,
                            enc_options,
                            palette,
                            move |_, cx| {
                                view_ent_dd.update(cx, |v, cx| {
                                    v.active_dropdown = if v.active_dropdown.as_deref()
                                        == Some("editor_encoding")
                                    {
                                        None
                                    } else {
                                        Some("editor_encoding".to_string())
                                    };
                                    cx.notify();
                                });
                            },
                            move |val, _, cx| {
                                view_ent_sel.update(cx, |v, cx| {
                                    v.state.remote_editor.encoding = val;
                                    v.active_dropdown = None;
                                    cx.notify();
                                });
                            },
                        ))
                        .child(render_checkbox(
                            "ed-line-nums",
                            "Line #",
                            ed.show_line_numbers,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let next = !v.state.remote_editor.show_line_numbers;
                                        v.state.remote_editor.show_line_numbers = next;
                                        v.inputs.remote_editor.update(cx, |ce, cx| {
                                            ce.show_line_numbers = next;
                                            cx.notify();
                                        });
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(render_checkbox(
                            "ed-word-wrap",
                            "Wrap",
                            ed.word_wrap,
                            palette,
                            {
                                let view_ent = cx.entity();
                                move |_, cx| {
                                    view_ent.update(cx, |v, cx| {
                                        let next = !v.state.remote_editor.word_wrap;
                                        v.state.remote_editor.word_wrap = next;
                                        v.inputs.remote_editor.update(cx, |ce, cx| {
                                            ce.word_wrap = next;
                                            cx.notify();
                                        });
                                        cx.notify();
                                    });
                                }
                            },
                        )),
                ),
        )
        // Multiline CodeEditorInput with line-number gutter
        .child(
            div()
                .w_full()
                .h(px(360.))
                .child(view.inputs.remote_editor.clone()),
        )
        // Status bar (Line/Col, line count) + Error banner
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .text_xs()
                .text_color(palette.text_muted)
                .child(format!(
                    "Ln {}, Col {} • {} lines",
                    ed.cursor_line,
                    ed.cursor_col,
                    ed.line_count()
                ))
                .child(format!(
                    "Staging: {}",
                    ed.local_staging_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "None".to_string())
                )),
        )
        .when_some(ed.save_error.clone(), |col, err| {
            col.child(
                div()
                    .p(px(8.))
                    .rounded(px(6.))
                    .bg(palette.danger_soft)
                    .text_xs()
                    .text_color(palette.danger)
                    .child(format!("Upload failed (changes preserved): {err}")),
            )
        })
        // Dirty-close guard confirmation bar (ConfirmSaveDiscardCancel)
        .when(view.dirty_editor_guard_open, |col| {
            col.child(
                div()
                    .p(px(10.))
                    .rounded(px(6.))
                    .bg(palette.warning_soft)
                    .border_1()
                    .border_color(palette.warning.opacity(0.4))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(palette.text_primary)
                            .child("Save changes before closing remote file?"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(6.))
                            .child(render_button(
                                "ed-guard-discard",
                                "Discard",
                                ButtonVariant::Danger,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent_guard_discard.update(cx, |v, cx| {
                                        v.force_close_remote_editor(window, cx);
                                    });
                                },
                            ))
                            .child(render_button(
                                "ed-guard-cancel",
                                "Cancel",
                                ButtonVariant::Secondary,
                                false,
                                palette,
                                move |_, cx| {
                                    view_ent_guard_cancel.update(cx, |v, cx| {
                                        v.dirty_editor_guard_open = false;
                                        cx.notify();
                                    });
                                },
                            ))
                            .child(render_button(
                                "ed-guard-save",
                                "Save & Close",
                                ButtonVariant::Primary,
                                false,
                                palette,
                                move |window, cx| {
                                    view_ent_guard_save.update(cx, |v, cx| {
                                        v.save_active_remote_editor(true, window, cx);
                                    });
                                },
                            )),
                    ),
            )
        });

    let title = format!(
        "{}{}",
        ed.remote_path.file_name().unwrap_or("Remote Editor"),
        if ed.dirty { " •" } else { "" }
    );

    let footer = div()
        .flex()
        .gap(px(8.))
        .child(render_button(
            "ed-close",
            "Close",
            ButtonVariant::Secondary,
            false,
            palette,
            move |window, cx| {
                view_ent_close.update(cx, |v, cx| v.try_close_remote_editor(window, cx));
            },
        ))
        .child(render_button(
            "ed-save",
            if ed.saving {
                "Uploading…"
            } else {
                "Save & Upload (⌘S)"
            },
            ButtonVariant::Primary,
            ed.saving,
            palette,
            move |window, cx| {
                view_ent_save.update(cx, |v, cx| v.save_active_remote_editor(false, window, cx));
            },
        ));

    render_modal_overlay(
        "remote-editor-modal",
        title,
        780.0,
        620.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| view_ent.update(cx, |v, cx| v.try_close_remote_editor(window, cx))
        },
        body,
        footer,
    )
}

pub fn render_quicklook_overlay(
    view: &mut RootWindowView,
    palette: ThemePalette,
    _window: &mut Window,
    cx: &mut Context<RootWindowView>,
) -> AnyElement {
    let ql = view.state.remote_editor.quicklook.clone();
    let view_ent_close = cx.entity();

    let preview_body: AnyElement = match ql.kind {
        QuickLookPreviewKind::Image => {
            if let Some(bytes) = ql.image_bytes.clone() {
                let format = match ql.mime_type.as_deref() {
                    Some("image/jpeg") => ImageFormat::Jpeg,
                    Some("image/gif") => ImageFormat::Gif,
                    Some("image/webp") => ImageFormat::Webp,
                    Some("image/svg+xml") => ImageFormat::Svg,
                    Some("image/bmp") => ImageFormat::Bmp,
                    Some("image/tiff") => ImageFormat::Tiff,
                    _ => ImageFormat::Png,
                };
                let image = Arc::new(Image::from_bytes(format, bytes));
                div()
                    .w_full()
                    .h(px(320.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(palette.surface_bg)
                    .rounded(px(6.))
                    .child(img(image).max_w_full().max_h(px(300.)))
                    .into_any_element()
            } else {
                div()
                    .text_xs()
                    .text_color(palette.text_muted)
                    .child("Image preview unavailable")
                    .into_any_element()
            }
        }
        QuickLookPreviewKind::Hex => div()
            .id("ql-hex-scroll")
            .w_full()
            .h(px(320.))
            .overflow_y_scroll()
            .p(px(10.))
            .rounded(px(6.))
            .bg(palette.surface_bg)
            .border_1()
            .border_color(palette.border_subtle)
            .text_xs()
            .text_color(palette.text_primary)
            .child(ql.hex_preview.unwrap_or_default())
            .into_any_element(),
        QuickLookPreviewKind::Text => div()
            .id("ql-text-scroll")
            .w_full()
            .h(px(320.))
            .overflow_y_scroll()
            .p(px(10.))
            .rounded(px(6.))
            .bg(palette.surface_bg)
            .border_1()
            .border_color(palette.border_subtle)
            .text_xs()
            .text_color(palette.text_primary)
            .child(ql.text_preview.unwrap_or_default())
            .into_any_element(),
        QuickLookPreviewKind::Metadata => div()
            .p(px(16.))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(8.))
            .child(render_icon(IconKind::File, 48.0, palette.accent))
            .child(
                div()
                    .text_xs()
                    .text_color(palette.text_secondary)
                    .child(format!(
                        "{} • {} bytes",
                        ql.mime_type
                            .as_deref()
                            .unwrap_or("application/octet-stream"),
                        ql.size_bytes
                    )),
            )
            .into_any_element(),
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
                .justify_between()
                .text_xs()
                .text_color(palette.text_secondary)
                .child(format!(
                    "{} ({})",
                    ql.mime_type.as_deref().unwrap_or("unknown"),
                    ql.size_bytes
                ))
                .child(
                    ql.modified_at
                        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                        .unwrap_or_default(),
                ),
        )
        .child(preview_body);

    let footer = render_button(
        "ql-close-btn",
        "Close",
        ButtonVariant::Primary,
        false,
        palette,
        move |window, cx| {
            view_ent_close.update(cx, |v, cx| {
                v.state.remote_editor.quicklook.close();
                v.close_active_sheet(window, cx);
            });
        },
    );

    render_modal_overlay(
        "quicklook-modal",
        format!("Quick Look — {}", ql.title),
        640.0,
        500.0,
        palette,
        {
            let view_ent = cx.entity();
            move |window, cx| {
                view_ent.update(cx, |v, cx| {
                    v.state.remote_editor.quicklook.close();
                    v.close_active_sheet(window, cx);
                })
            }
        },
        body,
        footer,
    )
}

impl RootWindowView {
    pub fn open_editor_for_selection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let pane = tab.pane(which).clone();
        let cancel = tab.new_child_cancel();
        let Some(node) = pane
            .selected_paths
            .first()
            .and_then(|p| pane.nodes.iter().find(|n| &n.path == p))
            .cloned()
        else {
            self.set_status("Select a file to edit", true);
            return;
        };
        if node.kind.is_folder_like() {
            return;
        }

        let bridge = self.engine.clone();
        match pane.endpoint {
            PaneEndpointKind::Remote { .. } => {
                self.spawn_engine(
                    window,
                    cx,
                    async move { bridge.open_remote_editor(tab_id, &node.path, &cancel).await },
                    |this, res, window, cx| match res {
                        Ok(model) => {
                            let content = model.content.clone();
                            let line_nums = model.show_line_numbers;
                            this.state.remote_editor = model;
                            this.dirty_editor_guard_open = false;
                            this.inputs.remote_editor.update(cx, |ce, cx| {
                                ce.set_content_silent(&content);
                                ce.show_line_numbers = line_nums;
                                cx.notify();
                            });
                            this.open_sheet(ActiveSheet::RemoteEditor, window, cx);
                        }
                        Err(e) => {
                            this.set_status(format!("Failed to open remote file: {e}"), true);
                        }
                    },
                );
            }
            PaneEndpointKind::Local { .. } => {
                let p = PathBuf::from(node.path.as_str());
                let vpath = node.path.clone();
                self.spawn_engine(
                    window,
                    cx,
                    async move { tokio::fs::read_to_string(&p).await },
                    move |this, res, window, cx| match res {
                        Ok(content) => {
                            let model = crate::state::RemoteEditorModel {
                                remote_path: vpath.clone(),
                                syntax: crate::state::RemoteEditorModel::detect_syntax_from_path(
                                    &vpath,
                                ),
                                content: content.clone(),
                                open: true,
                                dirty: false,
                                ..Default::default()
                            };
                            this.state.remote_editor = model;
                            this.dirty_editor_guard_open = false;
                            this.inputs.remote_editor.update(cx, |ce, cx| {
                                ce.set_content_silent(&content);
                                cx.notify();
                            });
                            this.open_sheet(ActiveSheet::RemoteEditor, window, cx);
                        }
                        Err(e) => this.set_status(format!("Failed to read file: {e}"), true),
                    },
                );
            }
        }
    }

    pub fn save_active_remote_editor(
        &mut self,
        close_after: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let which = tab.active_pane;
        let cancel = tab.new_child_cancel();
        let is_remote = matches!(tab.pane(which).endpoint, PaneEndpointKind::Remote { .. })
            && self.state.remote_editor.local_staging_path.is_some();

        let mut editor_clone = self.state.remote_editor.clone();
        self.state.remote_editor.saving = true;
        self.state.remote_editor.save_error = None;
        let bridge = self.engine.clone();

        if is_remote {
            self.spawn_engine(
                window,
                cx,
                async move {
                    let res = bridge
                        .save_remote_editor(tab_id, &mut editor_clone, &cancel)
                        .await;
                    (res, editor_clone)
                },
                move |this, (res, updated), window, cx| {
                    this.state.remote_editor = updated;
                    match res {
                        Ok(bytes) => {
                            this.dirty_editor_guard_open = false;
                            this.set_status(format!("Uploaded {bytes} bytes"), false);
                            if close_after {
                                let _ = this
                                    .engine
                                    .close_remote_editor(&mut this.state.remote_editor, false);
                                this.close_active_sheet(window, cx);
                            }
                        }
                        Err(e) => {
                            this.set_status(format!("Upload failed: {e}"), true);
                        }
                    }
                },
            );
        } else {
            let local_path = PathBuf::from(self.state.remote_editor.remote_path.as_str());
            let content = self.state.remote_editor.content.clone();
            self.spawn_engine(
                window,
                cx,
                async move { tokio::fs::write(&local_path, content.as_bytes()).await },
                move |this, res, window, cx| match res {
                    Ok(()) => {
                        this.state.remote_editor.mark_saved();
                        this.dirty_editor_guard_open = false;
                        this.set_status("Saved file", false);
                        if close_after {
                            this.close_active_sheet(window, cx);
                        }
                    }
                    Err(e) => {
                        this.state.remote_editor.mark_save_failed(e.to_string());
                    }
                },
            );
        }
    }

    pub fn try_close_remote_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.remote_editor.request_close() == CloseEditorGuard::ConfirmSaveDiscardCancel {
            self.dirty_editor_guard_open = true;
            cx.notify();
            return;
        }
        let _ = self
            .engine
            .close_remote_editor(&mut self.state.remote_editor, false);
        self.dirty_editor_guard_open = false;
        self.close_active_sheet(window, cx);
    }

    pub fn force_close_remote_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let _ = self
            .engine
            .close_remote_editor(&mut self.state.remote_editor, true);
        self.dirty_editor_guard_open = false;
        self.close_active_sheet(window, cx);
    }

    pub fn open_quicklook_for_node(
        &mut self,
        which: SelectedPane,
        node: &VfsNode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let tab = self.state.active_window().dual_pane.active_tab();
        let tab_id = tab.id;
        let cancel = tab.new_child_cancel();
        let ep = tab.pane(which).endpoint.clone();
        let path = node.path.clone();
        let bridge = self.engine.clone();

        self.spawn_engine(
            window,
            cx,
            async move {
                match ep {
                    PaneEndpointKind::Local { .. } => {
                        bridge
                            .open_local_quicklook(&PathBuf::from(path.as_str()), &cancel)
                            .await
                    }
                    PaneEndpointKind::Remote { .. } => {
                        bridge.open_remote_quicklook(tab_id, &path, &cancel).await
                    }
                }
            },
            |this, res, window, cx| match res {
                Ok(ql) => {
                    this.state.remote_editor.quicklook = ql;
                    this.open_sheet(ActiveSheet::QuickLook, window, cx);
                }
                Err(e) => this.set_status(format!("Quick Look failed: {e}"), true),
            },
        );
    }
}
