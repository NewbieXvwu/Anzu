// SPDX-License-Identifier: GPL-3.0-or-later

//! Minimal verified SPIR-V 1.0 vertex and fragment shaders for the offscreen
//! triangle readback smoke test (no runtime shader compiler required).

/// SPIR-V binary magic number (`SpvMagicNumber`).
pub const SPIRV_MAGIC: u32 = 0x0723_0203;
/// SPIR-V 1.0 version word (`1 << 16`).
pub const SPIRV_VERSION_1_0: u32 = 0x0001_0000;

/// Expected clear color (`RGBA8`: `0x10, 0x20, 0x30, 0xff`).
pub const CLEAR_COLOR_RGBA: [u8; 4] = [0x10, 0x20, 0x30, 0xff];
/// Expected triangle fill color (`RGBA8`: `0xe0, 0x40, 0x20, 0xff`).
pub const TRIANGLE_COLOR_RGBA: [u8; 4] = [0xe0, 0x40, 0x20, 0xff];

/// Encodes a SPIR-V instruction word `(word_count << 16) | opcode`.
const fn op(opcode: u16, word_count: u16) -> u32 {
    ((word_count as u32) << 16) | (opcode as u32)
}

/// Builds a SPIR-V 1.0 vertex shader equivalent to:
/// ```glsl
/// #version 450
/// layout(location = 0) in vec2 in_pos;
/// void main() {
///     gl_Position = vec4(in_pos, 0.0, 1.0);
/// }
/// ```
pub fn vertex_shader_words() -> Vec<u32> {
    // Result IDs:
    //  1 = %main
    //  2 = %void
    //  3 = %fn_void
    //  4 = %f32
    //  5 = %v2f32
    //  6 = %v4f32
    //  7 = %PerVertex (struct { vec4 gl_Position })
    //  8 = %ptr_out_pv
    //  9 = %gl_PerVertex
    // 10 = %i32
    // 11 = %i32_0
    // 12 = %ptr_in_v2
    // 13 = %in_pos
    // 14 = %c_zero (0.0f)
    // 15 = %c_one (1.0f)
    // 16 = %ptr_out_v4
    // 17 = %entry
    // 18 = %pos
    // 19 = %x
    // 20 = %y
    // 21 = %v4
    // 22 = %dst
    const BOUND: u32 = 23;
    const MAIN_W0: u32 = u32::from_le_bytes(*b"main");
    const MAIN_W1: u32 = 0;

    vec![
        // Header
        SPIRV_MAGIC,
        SPIRV_VERSION_1_0,
        0,     // generator
        BOUND, // id bound
        0,     // schema
        // OpCapability Shader(1)
        op(17, 2),
        1,
        // OpMemoryModel Logical(0) GLSL450(1)
        op(14, 3),
        0,
        1,
        // OpEntryPoint Vertex(0) %main "main" %gl_PerVertex %in_pos
        op(15, 7),
        0,
        1,
        MAIN_W0,
        MAIN_W1,
        9,
        13,
        // OpMemberDecorate %PerVertex 0 BuiltIn(11) Position(0)
        op(72, 5),
        7,
        0,
        11,
        0,
        // OpDecorate %PerVertex Block(2)
        op(71, 3),
        7,
        2,
        // OpDecorate %in_pos Location(30) 0
        op(71, 4),
        13,
        30,
        0,
        // Types & constants
        op(19, 2), // OpTypeVoid %2
        2,
        op(33, 3), // OpTypeFunction %3 %2
        3,
        2,
        op(22, 3), // OpTypeFloat %4 32
        4,
        32,
        op(23, 4), // OpTypeVector %5 %4 2
        5,
        4,
        2,
        op(23, 4), // OpTypeVector %6 %4 4
        6,
        4,
        4,
        op(30, 3), // OpTypeStruct %7 %6
        7,
        6,
        op(32, 4), // OpTypePointer %8 Output(3) %7
        8,
        3,
        7,
        op(59, 4), // OpVariable %8 %9 Output(3)
        8,
        9,
        3,
        op(21, 4), // OpTypeInt %10 32 1
        10,
        32,
        1,
        op(43, 4), // OpConstant %10 %11 0
        10,
        11,
        0,
        op(32, 4), // OpTypePointer %12 Input(1) %5
        12,
        1,
        5,
        op(59, 4), // OpVariable %12 %13 Input(1)
        12,
        13,
        1,
        op(43, 4), // OpConstant %4 %14 0.0f
        4,
        14,
        0.0f32.to_bits(),
        op(43, 4), // OpConstant %4 %15 1.0f
        4,
        15,
        1.0f32.to_bits(),
        op(32, 4), // OpTypePointer %16 Output(3) %6
        16,
        3,
        6,
        // Function %main
        op(54, 5), // OpFunction %2 %1 None(0) %3
        2,
        1,
        0,
        3,
        op(248, 2), // OpLabel %17
        17,
        op(61, 4), // OpLoad %5 %18 %13
        5,
        18,
        13,
        op(81, 5), // OpCompositeExtract %4 %19 %18 0
        4,
        19,
        18,
        0,
        op(81, 5), // OpCompositeExtract %4 %20 %18 1
        4,
        20,
        18,
        1,
        op(80, 7), // OpCompositeConstruct %6 %21 %19 %20 %14 %15
        6,
        21,
        19,
        20,
        14,
        15,
        op(65, 5), // OpAccessChain %16 %22 %9 %11
        16,
        22,
        9,
        11,
        op(62, 3), // OpStore %22 %21
        22,
        21,
        op(253, 1), // OpReturn
        op(56, 1),  // OpFunctionEnd
    ]
}

/// Builds a SPIR-V 1.0 fragment shader emitting `TRIANGLE_COLOR_RGBA`:
/// ```glsl
/// #version 450
/// layout(location = 0) out vec4 out_color;
/// void main() {
///     out_color = vec4(224.0/255.0, 64.0/255.0, 32.0/255.0, 1.0);
/// }
/// ```
pub fn fragment_shader_words() -> Vec<u32> {
    // Result IDs:
    //  1 = %main
    //  2 = %void
    //  3 = %fn_void
    //  4 = %f32
    //  5 = %v4f32
    //  6 = %ptr_out_v4
    //  7 = %out_color
    //  8 = %c_r
    //  9 = %c_g
    // 10 = %c_b
    // 11 = %c_a
    // 12 = %c_color
    // 13 = %entry
    const BOUND: u32 = 14;
    const MAIN_W0: u32 = u32::from_le_bytes(*b"main");
    const MAIN_W1: u32 = 0;

    let r = f32::from(TRIANGLE_COLOR_RGBA[0]) / 255.0;
    let g = f32::from(TRIANGLE_COLOR_RGBA[1]) / 255.0;
    let b = f32::from(TRIANGLE_COLOR_RGBA[2]) / 255.0;
    let a = f32::from(TRIANGLE_COLOR_RGBA[3]) / 255.0;

    vec![
        // Header
        SPIRV_MAGIC,
        SPIRV_VERSION_1_0,
        0,
        BOUND,
        0,
        // OpCapability Shader(1)
        op(17, 2),
        1,
        // OpMemoryModel Logical(0) GLSL450(1)
        op(14, 3),
        0,
        1,
        // OpEntryPoint Fragment(4) %main "main" %out_color
        op(15, 6),
        4,
        1,
        MAIN_W0,
        MAIN_W1,
        7,
        // OpExecutionMode %main OriginUpperLeft(7)
        op(16, 3),
        1,
        7,
        // OpDecorate %out_color Location(30) 0
        op(71, 4),
        7,
        30,
        0,
        // Types & constants
        op(19, 2), // OpTypeVoid %2
        2,
        op(33, 3), // OpTypeFunction %3 %2
        3,
        2,
        op(22, 3), // OpTypeFloat %4 32
        4,
        32,
        op(23, 4), // OpTypeVector %5 %4 4
        5,
        4,
        4,
        op(32, 4), // OpTypePointer %6 Output(3) %5
        6,
        3,
        5,
        op(59, 4), // OpVariable %6 %7 Output(3)
        6,
        7,
        3,
        op(43, 4), // OpConstant %4 %8 r
        4,
        8,
        r.to_bits(),
        op(43, 4), // OpConstant %4 %9 g
        4,
        9,
        g.to_bits(),
        op(43, 4), // OpConstant %4 %10 b
        4,
        10,
        b.to_bits(),
        op(43, 4), // OpConstant %4 %11 a
        4,
        11,
        a.to_bits(),
        op(44, 7), // OpConstantComposite %5 %12 %8 %9 %10 %11
        5,
        12,
        8,
        9,
        10,
        11,
        // Function %main
        op(54, 5), // OpFunction %2 %1 None(0) %3
        2,
        1,
        0,
        3,
        op(248, 2), // OpLabel %13
        13,
        op(62, 3), // OpStore %7 %12
        7,
        12,
        op(253, 1), // OpReturn
        op(56, 1),  // OpFunctionEnd
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_instruction_framing(words: &[u32]) {
        assert!(words.len() >= 5, "missing SPIR-V header");
        assert_eq!(words[0], SPIRV_MAGIC);
        assert_eq!(words[1], SPIRV_VERSION_1_0);
        assert!(words[3] > 1, "id bound must be > 1");
        assert_eq!(words[4], 0, "schema must be 0");

        let mut i = 5;
        let mut saw_function_end = false;
        while i < words.len() {
            let word_count = (words[i] >> 16) as usize;
            let opcode = (words[i] & 0xffff) as u16;
            assert!(word_count >= 1, "zero-length instruction at word {i}");
            assert!(
                i + word_count <= words.len(),
                "instruction at word {i} (opcode {opcode}, len {word_count}) overruns module"
            );
            if opcode == 56 {
                saw_function_end = true;
            }
            i += word_count;
        }
        assert_eq!(i, words.len());
        assert!(saw_function_end, "missing OpFunctionEnd");
    }

    #[test]
    fn embedded_spirv_shaders_have_valid_framing() {
        validate_instruction_framing(&vertex_shader_words());
        validate_instruction_framing(&fragment_shader_words());
    }
}
