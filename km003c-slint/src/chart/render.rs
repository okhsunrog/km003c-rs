//! Drawing the series on the GPU.

use super::*;

/// The GPU side of the chart, kept between frames.
pub struct Waveform {
    pub(super) doc: Weak<RefCell<Document>>,
    pub(super) renderer: PlotRenderer,
    pub(super) buffer: PlotBuffer,
    pub(super) loaded: Option<Loaded>,
}

/// What the GPU buffer holds: consecutive frames of one level.
pub(super) struct Loaded {
    pub(super) level: usize,
    pub(super) scales: [[f32; 2]; N],
    pub(super) generation: u64,
    /// The document the frames came from; see [`Document::instance`].
    pub(super) instance: u64,
    pub(super) first: f64,
    pub(super) last: f64,
    pub(super) count: usize,
}

impl State {
    pub fn render(&self, app: &App, gpu: &slint::GraphicsAPI<'_>, cache: &mut Option<Waveform>) {
        let ui = app.global::<Chart>();
        let Some(doc_rc) = self.current() else {
            if cache.take().is_some() {
                ui.set_waveform(Default::default());
            }
            return;
        };
        let slint::GraphicsAPI::WGPU31 { device, queue, .. } = gpu else {
            return;
        };
        if !crate::about::gpu_noted() {
            let info = device.adapter_info();
            crate::about::note_gpu(app, &format!("{:?}", info.backend), &info.name);
        }
        let doc = doc_rc.borrow();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let picked = doc.levels.pick(range);
        let Some((level, span, visible)) = picked.filter(|(_, _, v)| v.len() >= 2 && !self.size.contains(&0.)) else {
            if cache.take().is_some() {
                ui.set_waveform(Default::default());
            }
            return;
        };
        if cache.as_ref().is_none_or(|c| !c.doc.ptr_eq(&Rc::downgrade(doc_rc))) {
            *cache = Some(Waveform {
                doc: Rc::downgrade(doc_rc),
                buffer: PlotBuffer::new(N, CAPACITY),
                renderer: PlotRenderer::with_format(
                    device,
                    queue,
                    PlotConfig {
                        num_channels: N,
                        capacity: CAPACITY,
                        y_min: 0.,
                        y_max: 1.,
                        auto_range: false,
                        channel_colors: vec![[1.; 4]; N],
                    },
                    // See crate::plot_color.
                    if crate::FEMTOVG {
                        slint::wgpu_31::wgpu::TextureFormat::Rgba8Unorm
                    } else {
                        slint::wgpu_31::wgpu::TextureFormat::Rgba8UnormSrgb
                    },
                ),
                loaded: None,
            });
        }
        let wave = cache.as_mut().unwrap();
        let mut scales = [[0., 1.]; N];
        for axis in self.scales(&doc, range) {
            for (i, metric) in SERIES.iter().enumerate() {
                if metric.unit() == axis.unit {
                    scales[i] = axis.range;
                }
            }
        }
        let first = span.get(visible.start).time;
        let last = span.get(visible.end - 1).time;
        let fresh = |l: &Loaded| l.level == level && l.scales == scales && l.instance == doc.instance;
        let covers = |l: &Loaded| l.first <= first && l.last >= last;
        let upload = |frames: &mut dyn Iterator<Item = &Frame>, buffer: &PlotBuffer| {
            let mut times = Vec::new();
            let mut values = Vec::new();
            for frame in frames {
                times.push(frame.time);
                values.extend(
                    frame
                        .values
                        .iter()
                        .zip(scales)
                        .map(|(v, [lo, hi])| (v - lo) / (hi - lo)),
                );
            }
            buffer.push_timed_batch(&times, &values);
            times.len()
        };
        match &mut wave.loaded {
            // Frames of the finest level never change, so newer ones append.
            Some(l) if level == 0 && fresh(l) && l.first <= first && l.last < last && l.last >= first => {
                let from = span.partition_point(|f| f.time <= l.last);
                let added = upload(&mut span.frames(from..span.len()), &wave.buffer);
                l.count = (l.count + added).min(CAPACITY);
                l.last = span.get(span.len() - 1).time;
                l.first = match span.len().checked_sub(l.count) {
                    Some(index) => span.get(index).time,
                    None => f64::NEG_INFINITY,
                };
            }
            Some(l) if fresh(l) && covers(l) && (level == 0 || l.generation == doc.generation) => {}
            _ => {
                let start = if span.len() <= CAPACITY {
                    0
                } else {
                    visible.start.min(span.len() - CAPACITY)
                };
                let end = (start + CAPACITY).min(span.len());
                wave.buffer.clear();
                upload(&mut span.frames(start..end), &wave.buffer);
                wave.loaded = Some(Loaded {
                    level,
                    scales,
                    generation: doc.generation,
                    instance: doc.instance,
                    first: span.get(start).time,
                    last: span.get(end - 1).time,
                    count: end - start,
                });
            }
        }
        let loaded = wave.loaded.as_ref().unwrap();
        let newest = span.partition_point(|f| f.time <= loaded.last).saturating_sub(1);
        let scale = app.window().scale_factor();
        let colors = app.global::<DataColors>().get_series();
        let colors: Vec<_> = (0..N)
            .map(|i| crate::plot_color(colors.row_data(i).unwrap_or_default(), self.shown[i]))
            .collect();
        wave.renderer.set_channel_colors(&colors);
        let result = wave.renderer.render_view(
            &wave.buffer,
            PlotView {
                width: (self.size[0] * scale).round() as u32,
                height: (self.size[1] * scale).round() as u32,
                visible_samples: visible.len() as u32,
                view_offset: newest.saturating_sub(visible.end - 1) as u32,
                scale_factor: scale,
                x_range: Some(range),
                y_range: Some([0., 1.]),
            },
        );
        if result.rendered {
            match slint::Image::try_from(result.texture) {
                Ok(image) => ui.set_waveform(image),
                Err(e) => tracing::warn!("Could not wrap the chart texture: {e:?}"),
            }
            app.window().request_redraw();
        }
    }
}
