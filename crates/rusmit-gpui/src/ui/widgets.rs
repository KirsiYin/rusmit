use crate::ui::theme::{IconKind, ThemePalette, render_icon};
use gpui::{
    AnyElement, App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId,
    ElementInputHandler, Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, Hsla,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, ScrollHandle, ShapedLine, SharedString, Size, Style, TextRun, UTF16Selection,
    UnderlineStyle, Window, actions, deferred, div, fill, point, prelude::*, px, relative, size,
};
use std::ops::Range;
use std::rc::Rc;

actions!(
    rusmit_widgets,
    [
        WidgetBackspace,
        WidgetDelete,
        WidgetLeft,
        WidgetRight,
        WidgetUp,
        WidgetDown,
        WidgetSelectLeft,
        WidgetSelectRight,
        WidgetSelectAll,
        WidgetHome,
        WidgetEnd,
        WidgetPaste,
        WidgetCut,
        WidgetCopy,
        WidgetEnter,
        WidgetTab,
    ]
);

pub fn register_widget_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", WidgetBackspace, Some("RusmitInput")),
        KeyBinding::new("delete", WidgetDelete, Some("RusmitInput")),
        KeyBinding::new("left", WidgetLeft, Some("RusmitInput")),
        KeyBinding::new("right", WidgetRight, Some("RusmitInput")),
        KeyBinding::new("up", WidgetUp, Some("RusmitCodeEditor")),
        KeyBinding::new("down", WidgetDown, Some("RusmitCodeEditor")),
        KeyBinding::new("shift-left", WidgetSelectLeft, Some("RusmitInput")),
        KeyBinding::new("shift-right", WidgetSelectRight, Some("RusmitInput")),
        KeyBinding::new("cmd-a", WidgetSelectAll, Some("RusmitInput")),
        KeyBinding::new("cmd-v", WidgetPaste, Some("RusmitInput")),
        KeyBinding::new("cmd-c", WidgetCopy, Some("RusmitInput")),
        KeyBinding::new("cmd-x", WidgetCut, Some("RusmitInput")),
        KeyBinding::new("home", WidgetHome, Some("RusmitInput")),
        KeyBinding::new("end", WidgetEnd, Some("RusmitInput")),
        KeyBinding::new("enter", WidgetEnter, Some("RusmitInput")),
        KeyBinding::new("tab", WidgetTab, Some("RusmitCodeEditor")),
    ]);
}

// ============================================================================
// Single-line TextInput (EntityInputHandler + FocusHandle + Password Masking)
// ============================================================================

pub type TextInputCallback = Rc<dyn Fn(&str, &mut Window, &mut App)>;
pub type CodeEditorCallback = Rc<dyn Fn(&str, usize, usize, &mut Window, &mut App)>;

pub struct TextInput {
    pub focus_handle: FocusHandle,
    pub content: String,
    pub placeholder: String,
    pub password_masked: bool,
    pub selected_range: Range<usize>,
    pub selection_reversed: bool,
    pub marked_range: Option<Range<usize>>,
    pub last_layout: Option<ShapedLine>,
    pub last_bounds: Option<Bounds<Pixels>>,
    pub scroll_offset_x: Pixels,
    pub is_selecting: bool,
    pub palette: ThemePalette,
    pub on_change: Option<TextInputCallback>,
    pub on_submit: Option<TextInputCallback>,
}

impl TextInput {
    pub fn new(cx: &mut Context<Self>, placeholder: impl Into<String>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: String::new(),
            placeholder: placeholder.into(),
            password_masked: false,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            scroll_offset_x: px(0.),
            is_selecting: false,
            palette: ThemePalette::light(),
            on_change: None,
            on_submit: None,
        }
    }

    pub fn with_value(mut self, value: impl Into<String>) -> Self {
        self.content = value.into();
        let len = self.content.len();
        self.selected_range = len..len;
        self
    }

    pub fn with_password_masked(mut self, masked: bool) -> Self {
        self.password_masked = masked;
        self
    }

    pub fn set_text_if_unfocused(&mut self, value: &str, window: &Window) {
        if !self.focus_handle.is_focused(window) && self.content != value {
            self.content = value.to_string();
            let len = self.content.len();
            self.selected_range = len..len;
            self.selection_reversed = false;
            self.marked_range = None;
        }
    }

    pub fn set_text(&mut self, value: impl Into<String>, cx: &mut Context<Self>) {
        self.content = value.into();
        let len = self.content.len();
        self.selected_range = len..len;
        self.selection_reversed = false;
        self.marked_range = None;
        cx.notify();
    }

    pub fn text(&self) -> &str {
        &self.content
    }

    fn display_string(&self) -> String {
        format_masked_display(&self.content, self.password_masked)
    }

    fn display_offset_for_raw(&self, raw_offset: usize) -> usize {
        display_offset_for_raw_text(&self.content, raw_offset, self.password_masked)
    }

    fn raw_offset_for_display(&self, display_offset: usize) -> usize {
        raw_offset_for_display_text(&self.content, display_offset, self.password_masked)
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = clamp_char_boundary(&self.content, offset);
        self.selected_range = clamped..clamped;
        self.selection_reversed = false;
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = clamp_char_boundary(&self.content, offset);
        if self.selection_reversed {
            self.selected_range.start = clamped;
        } else {
            self.selected_range.end = clamped;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify();
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        prev_char_boundary(&self.content, offset)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        next_char_boundary(&self.content, offset)
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        utf16_to_utf8_offset(&self.content, offset)
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        utf8_to_utf16_offset(&self.content, offset)
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return self.content.len();
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        let local_x = (position.x - bounds.left() + self.scroll_offset_x).max(px(0.));
        let display_idx = line.closest_index_for_x(local_x);
        self.raw_offset_for_display(display_idx)
    }

    fn left(&mut self, _: &WidgetLeft, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx);
        }
    }

    fn right(&mut self, _: &WidgetRight, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx);
        }
    }

    fn select_left(&mut self, _: &WidgetSelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &WidgetSelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &WidgetSelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        cx.notify();
    }

    fn home(&mut self, _: &WidgetHome, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
    }

    fn end(&mut self, _: &WidgetEnd, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), cx);
    }

    fn backspace(&mut self, _: &WidgetBackspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &WidgetDelete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn paste(&mut self, _: &WidgetPaste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let single_line = text.replace(['\r', '\n'], " ");
            self.replace_text_in_range(None, &single_line, window, cx);
        }
    }

    fn copy(&mut self, _: &WidgetCopy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.password_masked && !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &WidgetCut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            if !self.password_masked {
                cx.write_to_clipboard(ClipboardItem::new_string(
                    self.content[self.selected_range.clone()].to_string(),
                ));
            }
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn enter(&mut self, _: &WidgetEnter, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_submit.clone() {
            cb(&self.content, window, cx);
        }
        cx.notify();
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle);
        self.is_selecting = true;
        let idx = self.index_for_mouse_position(event.position);
        if event.modifiers.shift {
            self.select_to(idx, cx);
        } else {
            self.move_to(idx, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            let idx = self.index_for_mouse_position(event.position);
            self.select_to(idx, cx);
        }
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = clamp_char_boundary(&self.content, range.start);
        let end = clamp_char_boundary(&self.content, range.end);
        let sanitized = new_text.replace(['\r', '\n'], " ");
        self.content = format!(
            "{}{}{}",
            &self.content[..start],
            sanitized,
            &self.content[end..]
        );
        let next_pos = start + sanitized.len();
        self.selected_range = next_pos..next_pos;
        self.selection_reversed = false;
        self.marked_range = None;
        if let Some(cb) = self.on_change.clone() {
            cb(&self.content, window, cx);
        }
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = clamp_char_boundary(&self.content, range.start);
        let end = clamp_char_boundary(&self.content, range.end);
        self.content = format!(
            "{}{}{}",
            &self.content[..start],
            new_text,
            &self.content[end..]
        );
        if !new_text.is_empty() {
            self.marked_range = Some(start..start + new_text.len());
        } else {
            self.marked_range = None;
        }
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .map(|nr| {
                clamp_char_boundary(&self.content, nr.start + start)
                    ..clamp_char_boundary(&self.content, nr.end + start)
            })
            .unwrap_or_else(|| start + new_text.len()..start + new_text.len());
        if let Some(cb) = self.on_change.clone() {
            cb(&self.content, window, cx);
        }
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let range = self.range_from_utf16(&range_utf16);
        let disp_start = self.display_offset_for_raw(range.start);
        let disp_end = self.display_offset_for_raw(range.end);
        let scroll_x = self.scroll_offset_x;
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(disp_start) - scroll_x,
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(disp_end) - scroll_x,
                bounds.bottom(),
            ),
        ))
    }

    fn character_index_for_point(
        &mut self,
        pt_in: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let line_pt = self.last_bounds?.localize(&pt_in)?;
        let last_layout = self.last_layout.as_ref()?;
        let disp_idx = last_layout.index_for_x((line_pt.x + self.scroll_offset_x).max(px(0.)))?;
        let raw_idx = self.raw_offset_for_display(disp_idx);
        Some(self.offset_to_utf16(raw_idx))
    }
}

struct SingleLineTextElement {
    input: Entity<TextInput>,
}

struct SingleLinePrepaint {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
    scroll_offset_x: Pixels,
}

impl IntoElement for SingleLineTextElement {
    type Element = Self;
    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for SingleLineTextElement {
    type RequestLayoutState = ();
    type PrepaintState = SingleLinePrepaint;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = px(18.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let palette = input.palette;
        let is_empty = input.content.is_empty();
        let display_raw = if is_empty {
            input.placeholder.clone()
        } else {
            input.display_string()
        };
        let display_text: SharedString = display_raw.clone().into();
        let text_color = if is_empty {
            palette.text_muted
        } else {
            palette.text_primary
        };
        let style = window.text_style();
        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if !is_empty && !input.password_masked {
            if let Some(marked) = input.marked_range.as_ref() {
                let m_start = marked.start.min(display_text.len());
                let m_end = marked.end.min(display_text.len());
                vec![
                    TextRun {
                        len: m_start,
                        ..run.clone()
                    },
                    TextRun {
                        len: m_end - m_start,
                        underline: Some(UnderlineStyle {
                            color: Some(run.color),
                            thickness: px(1.0),
                            wavy: false,
                        }),
                        ..run.clone()
                    },
                    TextRun {
                        len: display_text.len().saturating_sub(m_end),
                        ..run
                    },
                ]
                .into_iter()
                .filter(|r| r.len > 0)
                .collect()
            } else {
                vec![run]
            }
        } else {
            vec![run]
        };

        let font_size = px(12.5);
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let cursor_raw = input.cursor_offset();
        let disp_cursor = if is_empty {
            0
        } else {
            input.display_offset_for_raw(cursor_raw)
        };
        let cursor_x = line.x_for_index(disp_cursor);
        let avail_w = (bounds.right() - bounds.left()).max(px(1.));
        let scroll_x = if is_empty {
            px(0.)
        } else {
            let max_scroll = (line.width - avail_w + px(6.)).max(px(0.));
            let mut sx = input.scroll_offset_x.min(max_scroll).max(px(0.));
            if cursor_x < sx + px(2.) {
                sx = (cursor_x - px(2.)).max(px(0.));
            } else if cursor_x > sx + avail_w - px(4.) {
                sx = (cursor_x - avail_w + px(4.)).max(px(0.));
            }
            sx
        };

        let (selection, cursor) = if !is_empty && !input.selected_range.is_empty() {
            let s0 = input.display_offset_for_raw(input.selected_range.start);
            let s1 = input.display_offset_for_raw(input.selected_range.end);
            let x0 = (bounds.left() + line.x_for_index(s0) - scroll_x)
                .max(bounds.left())
                .min(bounds.right());
            let x1 = (bounds.left() + line.x_for_index(s1) - scroll_x)
                .max(bounds.left())
                .min(bounds.right());
            (
                Some(fill(
                    Bounds::from_corners(point(x0, bounds.top()), point(x1, bounds.bottom())),
                    palette.selection_bg,
                )),
                None,
            )
        } else {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_x - scroll_x, bounds.top() + px(1.)),
                        size(px(1.5), (bounds.bottom() - bounds.top()) - px(2.)),
                    ),
                    palette.accent,
                )),
            )
        };

        SingleLinePrepaint {
            line: Some(line),
            cursor,
            selection,
            scroll_offset_x: scroll_x,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(sel) = prepaint.selection.take() {
            window.paint_quad(sel);
        }
        let scroll_x = prepaint.scroll_offset_x;
        if let Some(line) = prepaint.line.take() {
            let paint_origin = point(bounds.origin.x - scroll_x, bounds.origin.y);
            let _ = line.paint(paint_origin, px(18.), window, cx);
            if focus_handle.is_focused(window) {
                if let Some(cursor) = prepaint.cursor.take() {
                    window.paint_quad(cursor);
                }
            }
            self.input.update(cx, |inp, _| {
                inp.last_layout = Some(line);
                inp.last_bounds = Some(bounds);
                inp.scroll_offset_x = scroll_x;
            });
        }
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let focused = self.focus_handle.is_focused(window);
        let border_color = if focused {
            self.palette.accent
        } else {
            self.palette.border
        };

        div()
            .key_context("RusmitInput")
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::enter))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            .min_w(px(48.))
            .h(px(28.))
            .px(px(8.))
            .flex()
            .items_center()
            .rounded(px(6.))
            .bg(self.palette.input_bg)
            .border_1()
            .border_color(border_color)
            .overflow_hidden()
            .child(SingleLineTextElement { input: cx.entity() })
    }
}

// ============================================================================
// Multiline CodeEditorInput (Line numbers gutter + scroll sync + clipboard)
// ============================================================================

pub struct CodeEditorInput {
    pub focus_handle: FocusHandle,
    pub content: String,
    pub selected_range: Range<usize>,
    pub selection_reversed: bool,
    pub marked_range: Option<Range<usize>>,
    pub show_line_numbers: bool,
    pub word_wrap: bool,
    pub scroll_handle: ScrollHandle,
    pub palette: ThemePalette,
    pub font_size_px: f32,
    pub on_dirty_change: Option<CodeEditorCallback>,
}

impl CodeEditorInput {
    pub fn new(cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: String::new(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            show_line_numbers: true,
            word_wrap: false,
            scroll_handle: ScrollHandle::new(),
            palette: ThemePalette::light(),
            font_size_px: 13.0,
            on_dirty_change: None,
        }
    }

    pub fn set_content_silent(&mut self, text: &str) {
        if self.content != text {
            self.content = text.to_string();
            let len = self.content.len();
            self.selected_range =
                len.min(self.selected_range.start)..len.min(self.selected_range.end);
        }
    }

    pub fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    pub fn cursor_line_col(&self) -> (usize, usize) {
        compute_cursor_line_col(&self.content, self.cursor_offset())
    }

    pub fn line_slices(&self) -> Vec<(usize, Range<usize>)> {
        compute_line_slices(&self.content)
    }

    fn emit_change(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_dirty_change.clone() {
            let (line, col) = self.cursor_line_col();
            cb(&self.content, line, col, window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = clamp_char_boundary(&self.content, offset);
        self.selected_range = clamped..clamped;
        self.selection_reversed = false;
        cx.notify();
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = clamp_char_boundary(&self.content, offset);
        if self.selection_reversed {
            self.selected_range.start = clamped;
        } else {
            self.selected_range.end = clamped;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify();
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        prev_char_boundary(&self.content, offset)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        next_char_boundary(&self.content, offset)
    }

    fn move_vertical(&mut self, delta: isize, cx: &mut Context<Self>) {
        let (cur_line, cur_col) = self.cursor_line_col();
        let lines = self.line_slices();
        let cur_idx = cur_line.saturating_sub(1);
        let target_idx = if delta < 0 {
            cur_idx.saturating_sub(delta.unsigned_abs())
        } else {
            (cur_idx + delta as usize).min(lines.len().saturating_sub(1))
        };
        if let Some((_, range)) = lines.get(target_idx) {
            let line_str = &self.content[range.clone()];
            let char_target = cur_col.saturating_sub(1);
            let byte_in_line = line_str
                .char_indices()
                .nth(char_target)
                .map(|(i, _)| i)
                .unwrap_or(line_str.len());
            self.move_to(range.start + byte_in_line, cx);
        }
    }

    fn left(&mut self, _: &WidgetLeft, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx);
        }
    }

    fn right(&mut self, _: &WidgetRight, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.end, cx);
        }
    }

    fn up(&mut self, _: &WidgetUp, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertical(-1, cx);
    }

    fn down(&mut self, _: &WidgetDown, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertical(1, cx);
    }

    fn select_left(&mut self, _: &WidgetSelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &WidgetSelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &WidgetSelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        cx.notify();
    }

    fn home(&mut self, _: &WidgetHome, _: &mut Window, cx: &mut Context<Self>) {
        let cur = clamp_char_boundary(&self.content, self.cursor_offset());
        let line_start = self.content[..cur].rfind('\n').map(|i| i + 1).unwrap_or(0);
        self.move_to(line_start, cx);
    }

    fn end(&mut self, _: &WidgetEnd, _: &mut Window, cx: &mut Context<Self>) {
        let cur = clamp_char_boundary(&self.content, self.cursor_offset());
        let line_end = self.content[cur..]
            .find('\n')
            .map(|rel| cur + rel)
            .unwrap_or(self.content.len());
        self.move_to(line_end, cx);
    }

    fn backspace(&mut self, _: &WidgetBackspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &WidgetDelete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn enter(&mut self, _: &WidgetEnter, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "\n", window, cx);
    }

    fn tab(&mut self, _: &WidgetTab, window: &mut Window, cx: &mut Context<Self>) {
        self.replace_text_in_range(None, "    ", window, cx);
    }

    fn paste(&mut self, _: &WidgetPaste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text, window, cx);
        }
    }

    fn copy(&mut self, _: &WidgetCopy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &WidgetCut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        utf8_to_utf16_offset(&self.content, range.start)
            ..utf8_to_utf16_offset(&self.content, range.end)
    }

    fn range_from_utf16(&self, range: &Range<usize>) -> Range<usize> {
        utf16_to_utf8_offset(&self.content, range.start)
            ..utf16_to_utf8_offset(&self.content, range.end)
    }
}

impl EntityInputHandler for CodeEditorInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked_range.as_ref().map(|r| self.range_to_utf16(r))
    }

    fn unmark_text(&mut self, _: &mut Window, _: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = clamp_char_boundary(&self.content, range.start);
        let end = clamp_char_boundary(&self.content, range.end);
        self.content = format!(
            "{}{}{}",
            &self.content[..start],
            new_text,
            &self.content[end..]
        );
        let next = start + new_text.len();
        self.selected_range = next..next;
        self.selection_reversed = false;
        self.marked_range = None;
        self.emit_change(window, cx);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());
        let start = clamp_char_boundary(&self.content, range.start);
        let end = clamp_char_boundary(&self.content, range.end);
        self.content = format!(
            "{}{}{}",
            &self.content[..start],
            new_text,
            &self.content[end..]
        );
        self.marked_range = if new_text.is_empty() {
            None
        } else {
            Some(start..start + new_text.len())
        };
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .map(|nr| {
                clamp_char_boundary(&self.content, nr.start + start)
                    ..clamp_char_boundary(&self.content, nr.end + start)
            })
            .unwrap_or_else(|| start + new_text.len()..start + new_text.len());
        self.emit_change(window, cx);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        _: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        Some(utf8_to_utf16_offset(&self.content, self.cursor_offset()))
    }
}

impl Focusable for CodeEditorInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

struct CodeInputHook {
    editor: Entity<CodeEditorInput>,
}

impl IntoElement for CodeInputHook {
    type Element = Self;
    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for CodeInputHook {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = px(1.).into();
        style.size.height = px(1.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        _: &mut Window,
        _: &mut App,
    ) {
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let fh = self.editor.read(cx).focus_handle.clone();
        window.handle_input(
            &fh,
            ElementInputHandler::new(bounds, self.editor.clone()),
            cx,
        );
    }
}

impl Render for CodeEditorInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.palette;
        let focused = self.focus_handle.is_focused(window);
        let (cur_line, cur_col) = self.cursor_line_col();
        let lines = self.line_slices();
        let line_height = (self.font_size_px * 1.48).max(18.0);
        let show_gutter = self.show_line_numbers;
        let sel = self.selected_range.clone();

        div()
            .id("code-editor-container")
            .key_context("RusmitInput RusmitCodeEditor")
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::enter))
            .on_action(cx.listener(Self::tab))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, window, _| {
                    window.focus(&this.focus_handle);
                }),
            )
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.surface_bg)
            .border_1()
            .border_color(if focused {
                palette.accent
            } else {
                palette.border
            })
            .rounded(px(6.))
            .overflow_hidden()
            .child(CodeInputHook {
                editor: cx.entity(),
            })
            .child(
                div()
                    .id("code-editor-scroll")
                    .track_scroll(&self.scroll_handle)
                    .w_full()
                    .flex_1()
                    .min_h_0()
                    .overflow_scroll()
                    .p(px(6.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .w_full()
                            .children(lines.into_iter().map(|(line_ix, range)| {
                                let line_no = line_ix + 1;
                                let is_current = line_no == cur_line;
                                let line_text = self.content[range.clone()].to_string();
                                let has_sel = !sel.is_empty()
                                    && sel.start <= range.end
                                    && sel.end >= range.start;
                                let row_bg = if has_sel {
                                    palette.selection_bg
                                } else if is_current && focused {
                                    palette.accent_soft
                                } else {
                                    gpui::transparent_black()
                                };
                                let display_line = if is_current && focused {
                                    let char_idx = cur_col.saturating_sub(1);
                                    let mut chars: Vec<char> = line_text.chars().collect();
                                    let ins = char_idx.min(chars.len());
                                    chars.insert(ins, '|');
                                    chars.into_iter().collect::<String>()
                                } else if line_text.is_empty() {
                                    " ".to_string()
                                } else {
                                    line_text
                                };
                                let line_start = range.start;
                                div()
                                    .id(("code-line", line_ix))
                                    .w_full()
                                    .min_h(px(line_height))
                                    .flex()
                                    .flex_row()
                                    .items_start()
                                    .bg(row_bg)
                                    .rounded(px(3.))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        window.focus(&this.focus_handle);
                                        let end_pos = line_start
                                            + this.content[line_start..]
                                                .find('\n')
                                                .unwrap_or_else(|| this.content.len() - line_start);
                                        this.move_to(end_pos, cx);
                                    }))
                                    .when(show_gutter, |row| {
                                        row.child(
                                            div()
                                                .w(px(46.))
                                                .pr(px(10.))
                                                .flex_none()
                                                .text_right()
                                                .text_xs()
                                                .text_color(if is_current {
                                                    palette.accent
                                                } else {
                                                    palette.text_muted
                                                })
                                                .child(format!("{line_no}")),
                                        )
                                    })
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(self.font_size_px))
                                            .text_color(palette.text_primary)
                                            .when(!self.word_wrap, |d| d.whitespace_nowrap())
                                            .child(display_line),
                                    )
                            })),
                    ),
            )
    }
}

// ============================================================================
// Shared UI Primitives (Button, Badge, ToggleSwitch, Dropdown, Modal, Menu)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
    Ghost,
}

pub fn render_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    disabled: bool,
    palette: ThemePalette,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
) -> AnyElement {
    let (bg, fg, border, hover_bg) = match variant {
        ButtonVariant::Primary => (
            palette.accent,
            palette.text_on_accent,
            palette.accent,
            palette.accent_hover,
        ),
        ButtonVariant::Secondary => (
            palette.card_bg,
            palette.text_primary,
            palette.border,
            palette.surface_alt_bg,
        ),
        ButtonVariant::Danger => (
            palette.danger,
            palette.text_on_accent,
            palette.danger,
            palette.danger.opacity(0.85),
        ),
        ButtonVariant::Ghost => (
            gpui::transparent_black(),
            palette.text_secondary,
            gpui::transparent_black(),
            palette.accent_soft,
        ),
    };

    let base = div()
        .id(id)
        .h(px(28.))
        .px(px(10.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(5.))
        .rounded(px(6.))
        .bg(if disabled { bg.opacity(0.45) } else { bg })
        .border_1()
        .border_color(border)
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(if disabled { fg.opacity(0.55) } else { fg })
        .child(label.into());

    if disabled {
        base.into_any_element()
    } else {
        base.cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .on_click(move |_, window, cx| on_click(window, cx))
            .into_any_element()
    }
}

pub fn render_icon_button(
    id: impl Into<ElementId>,
    icon: IconKind,
    active: bool,
    palette: ThemePalette,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
) -> AnyElement {
    let bg = if active {
        palette.accent_soft
    } else {
        gpui::transparent_black()
    };
    let fg = if active {
        palette.accent
    } else {
        palette.text_secondary
    };
    div()
        .id(id)
        .w(px(28.))
        .h(px(26.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(5.))
        .bg(bg)
        .border_1()
        .border_color(if active {
            palette.accent.opacity(0.45)
        } else {
            gpui::transparent_black()
        })
        .cursor_pointer()
        .hover(move |s| s.bg(palette.accent_soft))
        .on_click(move |_, window, cx| on_click(window, cx))
        .child(render_icon(icon, 14.0, fg))
        .into_any_element()
}

pub fn render_badge(label: impl Into<SharedString>, bg: Hsla, fg: Hsla) -> AnyElement {
    div()
        .px(px(7.))
        .py(px(2.))
        .flex_none()
        .rounded(px(10.))
        .bg(bg)
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(fg)
        .child(label.into())
        .into_any_element()
}

pub fn render_toggle_switch(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
    palette: ThemePalette,
    on_toggle: impl Fn(&mut Window, &mut App) + 'static,
) -> AnyElement {
    let track_bg = if checked {
        palette.accent
    } else {
        palette.border
    };
    div()
        .id(id)
        .flex_none()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(8.))
        .cursor_pointer()
        .on_click(move |_, window, cx| on_toggle(window, cx))
        .child(
            div()
                .w(px(32.))
                .h(px(18.))
                .p(px(2.))
                .rounded(px(9.))
                .bg(track_bg)
                .flex()
                .items_center()
                .when(checked, |d| d.justify_end())
                .when(!checked, |d| d.justify_start())
                .child(
                    div()
                        .w(px(14.))
                        .h(px(14.))
                        .rounded(px(7.))
                        .bg(gpui::white()),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_primary)
                .child(label.into()),
        )
        .into_any_element()
}

pub fn render_checkbox(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
    palette: ThemePalette,
    on_toggle: impl Fn(&mut Window, &mut App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .flex_none()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(6.))
        .cursor_pointer()
        .on_click(move |_, window, cx| on_toggle(window, cx))
        .child(
            div()
                .w(px(15.))
                .h(px(15.))
                .rounded(px(4.))
                .flex()
                .items_center()
                .justify_center()
                .bg(if checked {
                    palette.accent
                } else {
                    palette.input_bg
                })
                .border_1()
                .border_color(if checked {
                    palette.accent
                } else {
                    palette.border
                })
                .when(checked, |d| {
                    d.child(render_icon(IconKind::Check, 11.0, palette.text_on_accent))
                }),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.text_primary)
                .child(label.into()),
        )
        .into_any_element()
}

pub struct DropdownOption {
    pub id: String,
    pub label: String,
}

pub fn render_dropdown_select(
    id: &'static str,
    current_label: impl Into<SharedString>,
    is_open: bool,
    options: Vec<DropdownOption>,
    palette: ThemePalette,
    on_toggle_open: impl Fn(&mut Window, &mut App) + 'static,
    on_select: impl Fn(String, &mut Window, &mut App) + Clone + 'static,
) -> AnyElement {
    div()
        .relative()
        .child(
            div()
                .id((id, 0usize))
                .h(px(28.))
                .px(px(10.))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .rounded(px(6.))
                .bg(palette.input_bg)
                .border_1()
                .border_color(if is_open {
                    palette.accent
                } else {
                    palette.border
                })
                .cursor_pointer()
                .on_click(move |_, window, cx| on_toggle_open(window, cx))
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_primary)
                        .child(current_label.into()),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(palette.text_muted)
                        .child(if is_open { "▲" } else { "▼" }),
                ),
        )
        .when(is_open, |wrap| {
            wrap.child(
                deferred(
                    div()
                        .id((id, 1usize))
                        .occlude()
                        .absolute()
                        .top(px(30.))
                        .left_0()
                        .min_w(px(180.))
                        .max_h(px(240.))
                        .overflow_y_scroll()
                        .bg(palette.elevated_bg)
                        .border_1()
                        .border_color(palette.border)
                        .rounded(px(6.))
                        .shadow_md()
                        .p(px(4.))
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .children(options.into_iter().enumerate().map(|(ix, opt)| {
                            let sel_cb = on_select.clone();
                            let val = opt.id.clone();
                            div()
                                .id((id, 100 + ix))
                                .px(px(8.))
                                .py(px(5.))
                                .rounded(px(4.))
                                .text_xs()
                                .text_color(palette.text_primary)
                                .cursor_pointer()
                                .hover(move |s| s.bg(palette.accent_soft))
                                .on_click(move |_, window, cx| sel_cb(val.clone(), window, cx))
                                .child(opt.label)
                        })),
                )
                .with_priority(10),
            )
        })
        .into_any_element()
}

pub fn render_popover_panel(
    id: impl Into<ElementId>,
    width_px: f32,
    palette: ThemePalette,
    body: impl IntoElement,
) -> AnyElement {
    div()
        .id(id)
        .occlude()
        .w(px(width_px))
        .bg(palette.elevated_bg)
        .border_1()
        .border_color(palette.border)
        .rounded(px(8.))
        .shadow_lg()
        .p(px(12.))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(body)
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
pub fn render_modal_overlay(
    id: impl Into<SharedString>,
    title: impl Into<SharedString>,
    width_px: f32,
    max_height_px: f32,
    palette: ThemePalette,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
    body: impl IntoElement,
    footer: impl IntoElement,
) -> AnyElement {
    let id_str: SharedString = id.into();
    let close_backdrop = on_close.clone();
    let close_btn = on_close;
    div()
        .id(id_str.clone())
        .occlude()
        .absolute()
        .inset_0()
        .bg(palette.overlay_scrim)
        .flex()
        .items_center()
        .justify_center()
        .p(px(16.))
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            close_backdrop(window, cx);
        })
        .child(
            div()
                .w(px(width_px))
                .max_w(relative(1.0))
                .max_h(px(max_height_px))
                .bg(palette.elevated_bg)
                .border_1()
                .border_color(palette.border)
                .rounded(px(10.))
                .shadow_xl()
                .flex()
                .flex_col()
                .overflow_hidden()
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .child(
                    div()
                        .w_full()
                        .h(px(42.))
                        .px(px(14.))
                        .flex_none()
                        .border_b_1()
                        .border_color(palette.border_subtle)
                        .bg(palette.toolbar_bg)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(palette.text_primary)
                                .truncate()
                                .child(title.into()),
                        )
                        .child(render_icon_button(
                            (id_str.clone(), 1usize),
                            IconKind::Close,
                            false,
                            palette,
                            move |window, cx| close_btn(window, cx),
                        )),
                )
                .child(
                    div()
                        .id((id_str.clone(), 2usize))
                        .w_full()
                        .flex_1()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .overflow_y_scroll()
                        .p(px(14.))
                        .child(body),
                )
                .child(
                    div()
                        .w_full()
                        .px(px(14.))
                        .py(px(10.))
                        .flex_none()
                        .border_t_1()
                        .border_color(palette.border_subtle)
                        .bg(palette.toolbar_bg)
                        .flex()
                        .items_center()
                        .justify_end()
                        .gap(px(8.))
                        .child(footer),
                ),
        )
        .into_any_element()
}

pub struct ContextMenuItemSpec {
    pub label: String,
    pub shortcut: Option<String>,
    pub destructive: bool,
    pub separator_before: bool,
    pub action_id: String,
}

pub const CONTEXT_MENU_WIDTH_PX: f32 = 230.0;
pub const CONTEXT_MENU_ITEM_HEIGHT_PX: f32 = 28.0;
pub const CONTEXT_MENU_SEPARATOR_HEIGHT_PX: f32 = 7.0;
pub const CONTEXT_MENU_CHROME_HEIGHT_PX: f32 = 10.0;
pub const CONTEXT_MENU_VIEWPORT_MARGIN_PX: f32 = 12.0;

/// Computes `(left, top, width, max_height)` in viewport pixels so every context-menu item
/// (including the bottom `Delete` row) stays strictly inside `viewport`, falling back to
/// internal vertical scrolling when the window itself is shorter than the menu.
pub fn compute_context_menu_bounds(
    position: Point<Pixels>,
    viewport: Size<Pixels>,
    item_count: usize,
    separator_count: usize,
) -> (f32, f32, f32, f32) {
    let menu_w = CONTEXT_MENU_WIDTH_PX;
    let content_h = (item_count as f32 * CONTEXT_MENU_ITEM_HEIGHT_PX)
        + (separator_count as f32 * CONTEXT_MENU_SEPARATOR_HEIGHT_PX)
        + CONTEXT_MENU_CHROME_HEIGHT_PX
        + 4.0;
    let vp_w = f32::from(viewport.width);
    let vp_h = f32::from(viewport.height);
    let margin = CONTEXT_MENU_VIEWPORT_MARGIN_PX;

    let max_card_h = (vp_h - margin * 2.0).max(120.0);
    let effective_h = content_h.min(max_card_h);

    let clamped_x = if vp_w > menu_w + margin * 2.0 {
        f32::from(position.x).clamp(margin, vp_w - menu_w - margin)
    } else {
        margin.min((vp_w - menu_w).max(0.0))
    };
    let clamped_y = if vp_h > effective_h + margin * 2.0 {
        f32::from(position.y).clamp(margin, vp_h - effective_h - margin)
    } else {
        margin.min((vp_h - effective_h).max(0.0))
    };

    (clamped_x, clamped_y, menu_w, max_card_h)
}

pub fn render_context_menu_overlay(
    position: Point<Pixels>,
    viewport: Size<Pixels>,
    items: Vec<ContextMenuItemSpec>,
    palette: ThemePalette,
    on_dismiss: impl Fn(&mut Window, &mut App) + Clone + 'static,
    on_select: impl Fn(String, &mut Window, &mut App) + Clone + 'static,
) -> AnyElement {
    let sep_count = items.iter().filter(|i| i.separator_before).count();
    let (clamped_x, clamped_y, menu_w, max_card_h) =
        compute_context_menu_bounds(position, viewport, items.len(), sep_count);
    let on_dismiss_left = on_dismiss.clone();
    let on_dismiss_right = on_dismiss;

    div()
        .id("context-menu-backdrop")
        .occlude()
        .absolute()
        .inset_0()
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            on_dismiss_left(window, cx)
        })
        .on_mouse_down(MouseButton::Right, move |_, window, cx| {
            on_dismiss_right(window, cx)
        })
        .child(
            div()
                .id("context-menu-card")
                .occlude()
                .absolute()
                .left(px(clamped_x))
                .top(px(clamped_y))
                .w(px(menu_w))
                .max_h(px(max_card_h))
                .overflow_y_scroll()
                .bg(palette.elevated_bg)
                .border_1()
                .border_color(palette.border)
                .rounded(px(8.))
                .shadow_lg()
                .p(px(4.))
                .flex()
                .flex_col()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                .children(items.into_iter().enumerate().map(|(ix, item)| {
                    let cb = on_select.clone();
                    let action_id = item.action_id.clone();
                    div()
                        .w_full()
                        .flex_none()
                        .flex()
                        .flex_col()
                        .when(item.separator_before, |d| {
                            d.child(
                                div()
                                    .my(px(3.))
                                    .h(px(1.))
                                    .w_full()
                                    .flex_none()
                                    .bg(palette.border_subtle),
                            )
                        })
                        .child(
                            div()
                                .id(("ctx-item", ix))
                                .w_full()
                                .h(px(CONTEXT_MENU_ITEM_HEIGHT_PX))
                                .flex_none()
                                .px(px(8.))
                                .rounded(px(5.))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(8.))
                                .cursor_pointer()
                                .hover(move |s| s.bg(palette.accent_soft))
                                .on_click(move |_, window, cx| cb(action_id.clone(), window, cx))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(if item.destructive {
                                            palette.danger
                                        } else {
                                            palette.text_primary
                                        })
                                        .truncate()
                                        .child(item.label),
                                )
                                .when_some(item.shortcut, |d, sc| {
                                    d.child(
                                        div()
                                            .flex_none()
                                            .text_xs()
                                            .text_color(palette.text_muted)
                                            .child(sc),
                                    )
                                }),
                        )
                })),
        )
        .into_any_element()
}

pub fn render_field_row(
    label: impl Into<SharedString>,
    palette: ThemePalette,
    control: impl IntoElement,
) -> AnyElement {
    render_field_row_sized(label, 145.0, palette, control)
}

pub fn render_field_row_compact(
    label: impl Into<SharedString>,
    palette: ThemePalette,
    control: impl IntoElement,
) -> AnyElement {
    render_field_row_sized(label, 92.0, palette, control)
}

pub fn render_field_row_sized(
    label: impl Into<SharedString>,
    label_width_px: f32,
    palette: ThemePalette,
    control: impl IntoElement,
) -> AnyElement {
    div()
        .w_full()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(10.))
        .child(
            div()
                .w(px(label_width_px))
                .flex_none()
                .text_xs()
                .text_color(palette.text_secondary)
                .truncate()
                .child(label.into()),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .w_full()
                .flex()
                .flex_row()
                .items_center()
                .child(control),
        )
        .into_any_element()
}

pub struct HoverTooltip {
    title: SharedString,
    subtitle: Option<SharedString>,
    palette: ThemePalette,
}

impl gpui::Render for HoverTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .max_w(px(640.))
            .px(px(10.))
            .py(px(6.))
            .rounded(px(6.))
            .bg(self.palette.elevated_bg)
            .border_1()
            .border_color(self.palette.border)
            .shadow_lg()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(self.palette.text_primary)
                    .whitespace_normal()
                    .child(self.title.clone()),
            )
            .when_some(self.subtitle.clone(), |col, sub| {
                col.child(
                    div()
                        .text_xs()
                        .text_color(self.palette.text_secondary)
                        .whitespace_normal()
                        .child(sub),
                )
            })
    }
}

pub fn build_hover_tooltip(
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    palette: ThemePalette,
    cx: &mut App,
) -> gpui::AnyView {
    let title = title.into();
    cx.new(|_| HoverTooltip {
        title,
        subtitle,
        palette,
    })
    .into()
}

pub fn render_progress_bar(
    fraction: Option<f32>,
    fill_color: Hsla,
    track_color: Hsla,
    height_px: f32,
) -> AnyElement {
    let radius = (height_px * 0.5).max(2.0);
    let inner = match fraction {
        Some(f) if f <= 0.0 => div().w(px(0.)).h_full().rounded(px(radius)).bg(fill_color),
        Some(f) => div()
            .w(relative(f.clamp(0.02, 1.0)))
            .h_full()
            .rounded(px(radius))
            .bg(fill_color),
        None => div()
            .w(relative(0.28))
            .h_full()
            .rounded(px(radius))
            .bg(fill_color.opacity(0.75)),
    };

    div()
        .w_full()
        .h(px(height_px))
        .rounded(px(radius))
        .bg(track_color)
        .overflow_hidden()
        .child(inner)
        .into_any_element()
}

pub fn format_transfer_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_eta_seconds(remaining_bytes: u64, bytes_per_sec: u64) -> Option<String> {
    if remaining_bytes == 0 || bytes_per_sec == 0 {
        return None;
    }
    let secs = remaining_bytes.div_ceil(bytes_per_sec);
    if secs >= 3600 {
        Some(format!("~{}h {}m left", secs / 3600, (secs % 3600) / 60))
    } else if secs >= 60 {
        Some(format!("~{}m {}s left", secs / 60, secs % 60))
    } else {
        Some(format!("~{secs}s left"))
    }
}

fn clamp_char_boundary(s: &str, idx: usize) -> usize {
    let mut clamped = idx.min(s.len());
    while clamped > 0 && !s.is_char_boundary(clamped) {
        clamped -= 1;
    }
    clamped
}

fn prev_char_boundary(content: &str, offset: usize) -> usize {
    let clamped = clamp_char_boundary(content, offset);
    content[..clamped]
        .char_indices()
        .next_back()
        .map(|(i, _)| i)
        .unwrap_or(0)
}

fn next_char_boundary(content: &str, offset: usize) -> usize {
    let clamped = clamp_char_boundary(content, offset);
    if clamped >= content.len() {
        return content.len();
    }
    content[clamped..]
        .chars()
        .next()
        .map(|c| clamped + c.len_utf8())
        .unwrap_or(content.len())
}

fn format_masked_display(content: &str, masked: bool) -> String {
    if masked {
        "•".repeat(content.chars().count())
    } else {
        content.to_string()
    }
}

fn display_offset_for_raw_text(content: &str, raw_offset: usize, masked: bool) -> usize {
    let clamped = clamp_char_boundary(content, raw_offset);
    if !masked {
        return clamped;
    }
    content[..clamped].chars().count() * '•'.len_utf8()
}

fn raw_offset_for_display_text(content: &str, display_offset: usize, masked: bool) -> usize {
    if !masked {
        return clamp_char_boundary(content, display_offset);
    }
    let char_idx = display_offset / '•'.len_utf8();
    content
        .char_indices()
        .nth(char_idx)
        .map(|(i, _)| i)
        .unwrap_or(content.len())
}

fn compute_cursor_line_col(content: &str, cursor_offset: usize) -> (usize, usize) {
    let offset = clamp_char_boundary(content, cursor_offset);
    let prefix = &content[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let last_nl = prefix.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let col = prefix[last_nl..].chars().count() + 1;
    (line, col)
}

fn compute_line_slices(content: &str) -> Vec<(usize, Range<usize>)> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut idx = 0usize;
    for (pos, ch) in content.char_indices() {
        if ch == '\n' {
            lines.push((idx, start..pos));
            start = pos + 1;
            idx += 1;
        }
    }
    lines.push((idx, start..content.len()));
    lines
}

fn utf16_to_utf8_offset(s: &str, utf16_offset: usize) -> usize {
    let mut utf8 = 0;
    let mut u16 = 0;
    for ch in s.chars() {
        if u16 >= utf16_offset {
            break;
        }
        u16 += ch.len_utf16();
        utf8 += ch.len_utf8();
    }
    utf8
}

fn utf8_to_utf16_offset(s: &str, utf8_offset: usize) -> usize {
    let clamped = clamp_char_boundary(s, utf8_offset);
    s[..clamped].chars().map(|c| c.len_utf16()).sum()
}

#[cfg(all(test, feature = "gpui-native"))]
mod tests {
    use super::*;

    #[test]
    fn format_transfer_bytes_and_eta_seconds_matrix() {
        let byte_cases = [
            (0u64, "0 B"),
            (512, "512 B"),
            (1024, "1.0 KiB"),
            (1536, "1.5 KiB"),
            (1024 * 1024, "1.0 MiB"),
            (5 * 1024 * 1024 + 512 * 1024, "5.5 MiB"),
            (1024 * 1024 * 1024, "1.00 GiB"),
            (5 * 1024 * 1024 * 1024 / 2, "2.50 GiB"),
        ];
        let actual_bytes: Vec<String> = byte_cases
            .into_iter()
            .map(|(b, _)| format_transfer_bytes(b))
            .collect();
        let expected_bytes: Vec<String> =
            byte_cases.into_iter().map(|(_, s)| s.to_string()).collect();
        assert_eq!(actual_bytes, expected_bytes);

        let eta_cases = [
            (0u64, 1000u64, None),
            (1000, 0, None),
            (1, 1000, Some("~1s left")),
            (45_000, 1000, Some("~45s left")),
            (125_000, 1000, Some("~2m 5s left")),
            (3_720_000, 1000, Some("~1h 2m left")),
        ];
        let actual_eta: Vec<Option<String>> = eta_cases
            .into_iter()
            .map(|(rem, bps, _)| format_eta_seconds(rem, bps))
            .collect();
        let expected_eta: Vec<Option<String>> = eta_cases
            .into_iter()
            .map(|(_, _, e)| e.map(ToString::to_string))
            .collect();
        assert_eq!(actual_eta, expected_eta);
    }

    #[test]
    fn context_menu_bounds_clamping_across_corners_and_compact_viewports() {
        let vp = size(px(1000.0), px(700.0));
        let (x_in, y_in, w_in, max_h) =
            compute_context_menu_bounds(point(px(200.0), px(150.0)), vp, 6, 2);
        assert_eq!(
            (x_in, y_in, w_in, max_h),
            (200.0, 150.0, CONTEXT_MENU_WIDTH_PX, 676.0)
        );

        let (x_tl, y_tl, _, _) = compute_context_menu_bounds(point(px(2.0), px(3.0)), vp, 6, 2);
        assert_eq!(
            (x_tl, y_tl),
            (
                CONTEXT_MENU_VIEWPORT_MARGIN_PX,
                CONTEXT_MENU_VIEWPORT_MARGIN_PX
            )
        );

        let (x_br, y_br, _, _) = compute_context_menu_bounds(point(px(980.0), px(690.0)), vp, 8, 2);
        assert!(x_br + CONTEXT_MENU_WIDTH_PX <= 1000.0 - CONTEXT_MENU_VIEWPORT_MARGIN_PX + 1e-3);
        assert!(y_br < 690.0);

        let compact_vp = size(px(210.0), px(150.0));
        let (cx_x, cx_y, cx_w, cx_max_h) =
            compute_context_menu_bounds(point(px(180.0), px(140.0)), compact_vp, 12, 3);
        assert_eq!(cx_w, CONTEXT_MENU_WIDTH_PX);
        assert_eq!(cx_max_h, 126.0);
        assert!(cx_x >= 0.0 && cx_y >= 0.0);
    }

    #[test]
    fn text_buffer_unicode_utf16_masking_and_multiline_cursor_helpers() {
        let sample = "aé🦀z";
        assert_eq!(clamp_char_boundary(sample, 2), 1);
        assert_eq!(clamp_char_boundary(sample, 5), 3);

        let mut forward_stops = vec![0usize];
        let mut cur = 0;
        while cur < sample.len() {
            cur = next_char_boundary(sample, cur);
            forward_stops.push(cur);
        }
        assert_eq!(forward_stops, vec![0, 1, 3, 7, 8]);
        assert_eq!(prev_char_boundary(sample, 7), 3);
        assert_eq!(prev_char_boundary(sample, 0), 0);

        for &byte_off in &forward_stops {
            let u16_off = utf8_to_utf16_offset(sample, byte_off);
            assert_eq!(utf16_to_utf8_offset(sample, u16_off), byte_off);
        }
        assert_eq!(utf8_to_utf16_offset(sample, sample.len()), 5);

        assert_eq!(format_masked_display(sample, false), "aé🦀z");
        assert_eq!(format_masked_display(sample, true), "••••");
        let bullet_bytes = '•'.len_utf8();
        assert_eq!(
            display_offset_for_raw_text(sample, 7, true),
            3 * bullet_bytes
        );
        assert_eq!(
            raw_offset_for_display_text(sample, 3 * bullet_bytes, true),
            7
        );

        let multi = "first\nsécond\nthird";
        let slices = compute_line_slices(multi);
        assert_eq!(slices.len(), 3);
        assert_eq!(&multi[slices[1].1.clone()], "sécond");
        assert_eq!(compute_cursor_line_col(multi, 0), (1, 1));
        assert_eq!(compute_cursor_line_col(multi, 9), (2, 3));
        assert_eq!(compute_cursor_line_col(multi, multi.len()), (3, 6));
    }
}
