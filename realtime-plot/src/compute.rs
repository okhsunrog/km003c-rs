use super::{MAX_CHANNELS, PlotConfig, PlotParams};
use std::ops::Range;

// Matches the `Colors` struct in shader.wgsl.
#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct ColorsUniform {
    data: [[f32; 4]; MAX_CHANNELS],
}

pub(super) struct Pipelines {
    params_buffer: wgpu::Buffer,
    times_buffer: wgpu::Buffer,
    pipeline: wgpu::RenderPipeline,
    line_pipeline: wgpu::RenderPipeline,
    peak_pipeline: wgpu::ComputePipeline,
    peak_bind_group: wgpu::BindGroup,
    pub(super) peak_width_capacity: u32,
    samples_buffer: wgpu::Buffer,
    colors_buffer: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
}

impl Pipelines {
    pub(super) fn new(
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        config: &PlotConfig,
        texture_format: wgpu::TextureFormat,
    ) -> Self {
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("plot_shader"),
            source: wgpu::ShaderSource::Wgsl(std::borrow::Cow::Borrowed(include_str!("shader.wgsl"))),
        });

        let samples_size = (config.capacity * config.num_channels * size_of::<f32>()) as u64;
        let samples_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_samples"),
            size: samples_size,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let times_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_times"),
            size: (config.capacity * size_of::<[f32; 2]>()) as u64,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let params_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_params"),
            size: size_of::<PlotParams>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let mut colors_data = ColorsUniform {
            data: [[0.0; 4]; MAX_CHANNELS],
        };
        for (i, c) in config.channel_colors.iter().enumerate() {
            colors_data.data[i] = *c;
        }
        let colors_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_colors"),
            size: size_of::<ColorsUniform>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        queue.write_buffer(&colors_buffer, 0, bytemuck::bytes_of(&colors_data));

        // Slint requests the adapter's full texture resolution, which can be
        // larger than our storage binding limit (e.g. 65536 columns on Mali).
        let peak_width_capacity = device
            .limits()
            .max_texture_dimension_2d
            .min((device.limits().max_storage_buffer_binding_size / (config.num_channels as u64 * 16)) as u32);
        let peaks_buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("plot_peaks"),
            size: u64::from(peak_width_capacity) * config.num_channels as u64 * 16,
            usage: wgpu::BufferUsages::STORAGE,
            mapped_at_creation: false,
        });
        let mut entries = vec![
            wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::FRAGMENT | wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: true },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
            wgpu::BindGroupLayoutEntry {
                binding: 1,
                visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
            wgpu::BindGroupLayoutEntry {
                binding: 2,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: true },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
        ];
        entries.extend([
            wgpu::BindGroupLayoutEntry {
                binding: 3,
                visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: true },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
            wgpu::BindGroupLayoutEntry {
                binding: 4,
                visibility: wgpu::ShaderStages::VERTEX | wgpu::ShaderStages::FRAGMENT | wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
        ]);
        let bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("plot_bgl"),
            entries: &entries,
        });
        entries[2].visibility = wgpu::ShaderStages::COMPUTE;
        entries[2].ty = wgpu::BindingType::Buffer {
            ty: wgpu::BufferBindingType::Storage { read_only: false },
            has_dynamic_offset: false,
            min_binding_size: None,
        };
        let peak_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("plot_peak_bgl"),
            entries: &entries,
        });
        let peak_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("plot_peak_bg"),
            layout: &peak_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: times_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: params_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: samples_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: colors_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: peaks_buffer.as_entire_binding(),
                },
            ],
        });
        let peak_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("plot_peak_layout"),
            bind_group_layouts: &[Some(&peak_bgl)],
            immediate_size: 0,
        });
        let peak_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("plot_reduce"),
            source: wgpu::ShaderSource::Wgsl(include_str!("reduce.wgsl").into()),
        });
        let peak_pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("plot_reduce"),
            layout: Some(&peak_layout),
            module: &peak_shader,
            entry_point: Some("reduce"),
            compilation_options: Default::default(),
            cache: None,
        });

        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("plot_bg"),
            layout: &bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: times_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: params_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: peaks_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: samples_buffer.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: colors_buffer.as_entire_binding(),
                },
            ],
        });

        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("plot_pipeline_layout"),
            bind_group_layouts: &[Some(&bgl)],
            immediate_size: 0,
        });

        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("plot_pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_main"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_main"),
                compilation_options: Default::default(),
                targets: &[Some(texture_format.into())],
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        let line_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("plot_lines"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState {
                module: &shader,
                entry_point: Some("vs_line"),
                buffers: &[],
                compilation_options: Default::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &shader,
                entry_point: Some("fs_line"),
                compilation_options: Default::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: texture_format,
                    blend: Some(wgpu::BlendState::PREMULTIPLIED_ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        Self {
            params_buffer,
            times_buffer,
            samples_buffer,
            colors_buffer,
            pipeline,
            line_pipeline,
            peak_pipeline,
            peak_bind_group,
            bind_group,
            peak_width_capacity,
        }
    }
    pub(super) fn upload(
        &self,
        queue: &wgpu::Queue,
        samples: &[f32],
        times: &[[f32; 2]],
        channels: usize,
        uploads: &[Range<usize>],
    ) {
        for range in uploads {
            queue.write_buffer(
                &self.samples_buffer,
                (range.start * size_of::<f32>()) as u64,
                bytemuck::cast_slice(&samples[range.clone()]),
            );
        }
        for range in uploads {
            let frames = range.start / channels..range.end / channels;
            queue.write_buffer(
                &self.times_buffer,
                (frames.start * size_of::<[f32; 2]>()) as u64,
                bytemuck::cast_slice(&times[frames]),
            );
        }
    }
    pub(super) fn prepare(
        &self,
        queue: &wgpu::Queue,
        encoder: &mut wgpu::CommandEncoder,
        params: &PlotParams,
        reduce_peaks: bool,
    ) {
        queue.write_buffer(&self.params_buffer, 0, bytemuck::bytes_of(params));
        if reduce_peaks {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("plot_reduce"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&self.peak_pipeline);
            pass.set_bind_group(0, &self.peak_bind_group, &[]);
            pass.dispatch_workgroups((params.texture_width * params.num_channels).div_ceil(64), 1, 1);
        }
    }
    pub(super) fn draw(&self, rpass: &mut wgpu::RenderPass<'_>, params: &PlotParams) {
        let use_lines = params.visible_samples as f32 / params.texture_width as f32 * params.scale <= 8.0;
        rpass.set_pipeline(if use_lines { &self.line_pipeline } else { &self.pipeline });
        rpass.set_bind_group(0, &self.bind_group, &[]);
        if use_lines {
            rpass.draw(0..6, 0..((params.visible_samples - 1) * params.num_channels));
        } else {
            rpass.draw(0..3, 0..1);
        }
    }
    pub(super) fn set_colors(&self, queue: &wgpu::Queue, colors: &[[f32; 4]]) {
        let mut uniform = ColorsUniform {
            data: [[0.0; 4]; MAX_CHANNELS],
        };
        uniform.data[..colors.len()].copy_from_slice(colors);
        queue.write_buffer(&self.colors_buffer, 0, bytemuck::bytes_of(&uniform));
    }
}
