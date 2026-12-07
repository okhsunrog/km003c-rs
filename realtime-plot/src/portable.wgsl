// Endpoint coordinates are in physical pixels, measured from the top left.
@group(0) @binding(0) var<uniform> viewport: vec4<f32>;

struct Vertex {
    @builtin(position) pos: vec4<f32>,
    @location(0) local: vec2<f32>,
    @location(1) extent: f32,
    @location(2) color: vec4<f32>,
}

@vertex
fn vertex_main(
    @builtin(vertex_index) vertex: u32,
    @location(0) endpoints: vec4<f32>,
    @location(1) color: vec4<f32>,
) -> Vertex {
    let start = endpoints.xy;
    let delta = endpoints.zw - start;
    let extent = length(delta);
    let direction = select(vec2<f32>(1., 0.), delta / max(extent, 1e-12), extent > 0.);
    let normal = vec2<f32>(-direction.y, direction.x);
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0, -1), vec2<f32>(1, -1), vec2<f32>(0, 1),
        vec2<f32>(0, 1), vec2<f32>(1, -1), vec2<f32>(1, 1),
    );
    let corner = corners[vertex];
    let radius = 2. * viewport.z;
    let local = vec2<f32>(mix(-radius, extent + radius, corner.x), corner.y * radius);
    let pixel = start + direction * local.x + normal * local.y;
    let clip = pixel / viewport.xy * vec2<f32>(2., -2.) + vec2<f32>(-1., 1.);
    return Vertex(vec4<f32>(clip, 0., 1.), local, extent, color);
}

@fragment
fn fragment_main(input: Vertex) -> @location(0) vec4<f32> {
    let nearest_x = clamp(input.local.x, 0., input.extent);
    let distance = length(input.local - vec2<f32>(nearest_x, 0.));
    let alpha = (1. - smoothstep(0., 1.5 * viewport.z, distance)) * input.color.a;
    return vec4<f32>(input.color.rgb * alpha, alpha);
}
