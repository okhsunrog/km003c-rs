//! WebGL 2 path. Reduce dense traces to min/max in each screen column on
//! the CPU and draw the resulting segments with instanced vertex attributes.
use super::{PlotConfig, PlotParams};

#[repr(C)]
#[derive(Copy, Clone, bytemuck::Pod, bytemuck::Zeroable)]
struct Segment {
    endpoints: [f32; 4],
    color: [f32; 4],
}

pub(super) struct Pipelines {
    pipeline: wgpu::RenderPipeline,
    uniforms: wgpu::Buffer,
    bindings: wgpu::BindGroup,
    instances: wgpu::Buffer,
    segments: Vec<Segment>,
    extrema: Vec<[f32; 2]>,
    pub(super) peak_width_capacity: u32,
}

impl Pipelines {
    pub(super) fn new(
        device: &wgpu::Device,
        _queue: &wgpu::Queue,
        _config: &PlotConfig,
        format: wgpu::TextureFormat,
    ) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("plot_segments"),
            source: wgpu::ShaderSource::Wgsl(include_str!("portable.wgsl").into()),
        });
        let instance_layout = wgpu::VertexBufferLayout {
            array_stride: size_of::<Segment>() as u64,
            step_mode: wgpu::VertexStepMode::Instance,
            attributes: &wgpu::vertex_attr_array![0 => Float32x4, 1 => Float32x4],
        };
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("plot_segments"),
            layout: None,
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vertex_main"),
                compilation_options: Default::default(),
                buffers: &[Some(instance_layout)],
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fragment_main"),
                compilation_options: Default::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format,
                    blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            primitive: Default::default(),
            depth_stencil: None,
            multisample: Default::default(),
            multiview_mask: None,
            cache: None,
        });
        let uniforms = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_viewport"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let bindings = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("plot_viewport"),
            layout: &pipeline.get_bind_group_layout(0),
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: uniforms.as_entire_binding(),
            }],
        });
        Self {
            pipeline,
            uniforms,
            bindings,
            instances: instance_buffer(device, 1),
            segments: Vec::new(),
            extrema: Vec::new(),
            peak_width_capacity: device.limits().max_texture_dimension_2d,
        }
    }

    pub(super) fn prepare(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        p: &PlotParams,
        samples: &[f32],
        times: &[[f32; 2]],
        colors: &[[f32; 4]],
    ) {
        self.segments.clear();
        let width = p.texture_width as usize;
        let dense = p.visible_samples as f32 * p.scale > 8.0 * width as f32;
        let start = (u64::from(p.write_pos) + 2 * u64::from(p.num_samples)
            - u64::from(p.visible_samples)
            - u64::from(p.view_offset))
            % u64::from(p.num_samples);
        for (channel, &color) in colors.iter().enumerate().filter(|(_, c)| c[3] > 0.) {
            if dense {
                self.extrema.clear();
                self.extrema.resize(width, [f32::INFINITY, f32::NEG_INFINITY]);
            }
            let mut previous: Option<[f32; 2]> = None;
            for index in 0..p.visible_samples {
                let ring = (start as usize + index as usize) % p.num_samples as usize;
                let value = samples[ring * colors.len() + channel];
                if !value.is_finite() {
                    previous = None;
                    continue;
                }
                let x = if p.timed == 0 {
                    index as f32 / (p.visible_samples - 1) as f32
                } else {
                    ((times[ring][0] - p.x_min_hi) + (times[ring][1] - p.x_min_lo)) / p.x_span
                } * width as f32;
                let y = (1. - (value - p.y_min) / (p.y_max - p.y_min)) * p.texture_height as f32;
                if dense && (0.0..=width as f32).contains(&x) {
                    extend(&mut self.extrema[(x as usize).min(width - 1)], y);
                }
                if let Some([ax, ay]) = previous
                    && x >= 0.
                    && ax <= width as f32
                {
                    if dense {
                        // In a sparsely sampled interval interpolate at the pixel
                        // boundaries; never bridge a missing (NaN) measurement.
                        let dx = x - ax;
                        if dx > 0. {
                            let first = ax.ceil().max(0.) as usize;
                            let last = (x.floor() as usize).min(width);
                            for boundary in first..=last {
                                let v = ay + (y - ay) * ((boundary as f32 - ax) / dx);
                                if boundary > 0 {
                                    extend(&mut self.extrema[boundary - 1], v);
                                }
                                if boundary < width {
                                    extend(&mut self.extrema[boundary], v);
                                }
                            }
                        }
                    } else {
                        self.segments.push(Segment {
                            endpoints: [ax, ay, x, y],
                            color,
                        });
                    }
                }
                previous = Some([x, y]);
            }
            if dense {
                for (column, &[lo, hi]) in self.extrema.iter().enumerate().filter(|(_, v)| v[0] <= v[1]) {
                    let x = column as f32 + 0.5;
                    self.segments.push(Segment {
                        endpoints: [x, lo, x, hi],
                        color,
                    });
                }
            }
        }
        let bytes = bytemuck::cast_slice(&self.segments);
        if self.instances.size() < bytes.len() as u64 {
            self.instances = instance_buffer(device, self.segments.len().next_power_of_two());
        }
        if !bytes.is_empty() {
            queue.write_buffer(&self.instances, 0, bytes);
        }
        queue.write_buffer(
            &self.uniforms,
            0,
            bytemuck::cast_slice(&[p.texture_width as f32, p.texture_height as f32, p.scale, 0.]),
        );
    }
    pub(super) fn draw(&self, pass: &mut wgpu::RenderPass<'_>, _params: &PlotParams) {
        pass.set_pipeline(&self.pipeline);
        pass.set_bind_group(0, &self.bindings, &[]);
        pass.set_vertex_buffer(0, self.instances.slice(..));
        pass.draw(0..6, 0..self.segments.len() as u32);
    }
}

fn extend(bounds: &mut [f32; 2], value: f32) {
    bounds[0] = bounds[0].min(value);
    bounds[1] = bounds[1].max(value);
}

fn instance_buffer(device: &wgpu::Device, count: usize) -> wgpu::Buffer {
    device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("plot_segment_instances"),
        size: (count * size_of::<Segment>()) as u64,
        usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    })
}
