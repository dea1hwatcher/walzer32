use std::collections::HashMap;
#[cfg(target_os = "android")]
use std::ffi::{CStr, CString, c_char, c_void};
use walzer32_core::{GuestAddr, Memory, MemoryError, Reg};
use walzer32_elf::SymbolResolver;
use crate::host::{HostBridge, RawFnPtr};

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __android_log_print(
        prio: std::os::raw::c_int,
        tag: *const std::os::raw::c_char,
        fmt: *const std::os::raw::c_char,
        ...
    ) -> std::os::raw::c_int;
}

fn log_gles_warn(msg: &str) {
    #[cfg(target_os = "android")]
    unsafe {
        if let Ok(c_msg) = CString::new(msg.replace('\0', " ")) {
            __android_log_print(
                5,
                b"Walzer32GLES\0".as_ptr() as *const c_char,
                b"%s\0".as_ptr() as *const c_char,
                c_msg.as_ptr(),
            );
        }
    }
    #[cfg(not(target_os = "android"))]
    eprintln!("[Walzer32GLES] {}", msg);
}

pub const GLES_SVC_MAGIC: u32 = 0xE60000; // 'G' << 16

// EGL Constants
pub const EGL_NO_CONTEXT: u32 = 0;
pub const EGL_NO_SURFACE: u32 = 0;
pub const EGL_NO_DISPLAY: u32 = 0;
pub const EGL_DEFAULT_DISPLAY: u32 = 0;
pub const EGL_TRUE: u32 = 1;
pub const EGL_FALSE: u32 = 0;

pub const EGL_SUCCESS: u32 = 0x3000;
pub const EGL_NOT_INITIALIZED: u32 = 0x3001;
pub const EGL_BAD_ACCESS: u32 = 0x3002;
pub const EGL_BAD_ALLOC: u32 = 0x3003;
pub const EGL_BAD_ATTRIBUTE: u32 = 0x3004;
pub const EGL_BAD_CONFIG: u32 = 0x3005;
pub const EGL_BAD_CONTEXT: u32 = 0x3006;
pub const EGL_BAD_CURRENT_SURFACE: u32 = 0x3007;
pub const EGL_BAD_DISPLAY: u32 = 0x3008;
pub const EGL_BAD_MATCH: u32 = 0x3009;
pub const EGL_BAD_NATIVE_PIXMAP: u32 = 0x300A;
pub const EGL_BAD_NATIVE_WINDOW: u32 = 0x300B;
pub const EGL_BAD_PARAMETER: u32 = 0x300C;
pub const EGL_BAD_SURFACE: u32 = 0x300D;
pub const EGL_CONTEXT_LOST: u32 = 0x300E;

pub const EGL_NONE: u32 = 0x3038;
pub const EGL_WIDTH: u32 = 0x3057;
pub const EGL_HEIGHT: u32 = 0x3056;
pub const EGL_DRAW: u32 = 0x3059;
pub const EGL_READ: u32 = 0x305A;
pub const EGL_TEXTURE_FORMAT: u32 = 0x3080;
pub const EGL_TEXTURE_TARGET: u32 = 0x3081;
pub const EGL_CONTEXT_CLIENT_VERSION: u32 = 0x3098;

// EGL Sync / Fence Constants (EGL_KHR_fence_sync)
pub const EGL_SYNC_FENCE_KHR: u32 = 0x30FA;
pub const EGL_SYNC_TYPE_KHR: u32 = 0x30F7;
pub const EGL_SYNC_STATUS_KHR: u32 = 0x30F1;
pub const EGL_SIGNALED_KHR: u32 = 0x30F2;
pub const EGL_UNSIGNALED_KHR: u32 = 0x30F3;
pub const EGL_CONDITION_SATISFIED_KHR: u32 = 0x30F6;
pub const EGL_TIMEOUT_EXPIRED_KHR: u32 = 0x30F5;
pub const EGL_SYNC_FLUSH_COMMANDS_BIT_KHR: u32 = 0x0001;
pub const EGL_FOREVER_KHR: u64 = 0xFFFF_FFFF_FFFF_FFFF;

// OpenGL ES String Queries (glGetString name)
pub const GL_VENDOR: u32 = 0x1F00;
pub const GL_RENDERER: u32 = 0x1F01;
pub const GL_VERSION: u32 = 0x1F02;
pub const GL_EXTENSIONS: u32 = 0x1F03;
pub const GL_SHADING_LANGUAGE_VERSION: u32 = 0x8B8C;

// OpenGL ES Modes
pub const GL_TRIANGLES: u32 = 0x0004;
pub const GL_COLOR_BUFFER_BIT: u32 = 0x00004000;
pub const GL_DEPTH_BUFFER_BIT: u32 = 0x00000100;

// OpenGL ES Textures & Framebuffers
pub const GL_TEXTURE_2D: u32 = 0x0DE1;
pub const GL_TEXTURE_CUBE_MAP: u32 = 0x8513;
pub const GL_FRAMEBUFFER: u32 = 0x8D40;
pub const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;
pub const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
pub const GL_DEPTH_ATTACHMENT: u32 = 0x8D00;
pub const GL_RGBA: u32 = 0x1908;
pub const GL_RGB: u32 = 0x1907;
pub const GL_UNSIGNED_BYTE: u32 = 0x1401;
pub const GL_HALF_FLOAT_OES: u32 = 0x8D61;

/// Returns the byte size of a single OpenGL ES pixel component type.
/// `GL_HALF_FLOAT_OES` (`0x8D61`) is 2 bytes per component.
pub fn gl_type_byte_size(pixel_type: u32) -> usize {
    match pixel_type {
        0x1400 | 0x1401 => 1,                         // GL_BYTE, GL_UNSIGNED_BYTE
        0x1402 | 0x1403 | GL_HALF_FLOAT_OES | 0x140B => 2, // GL_SHORT, GL_UNSIGNED_SHORT, GL_HALF_FLOAT_OES, GL_HALF_FLOAT
        0x1404 | 0x1405 | 0x1406 | 0x140C => 4,       // GL_INT, GL_UNSIGNED_INT, GL_FLOAT, GL_FIXED
        _ => 1,
    }
}

pub const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
pub const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
pub const GL_TEXTURE_WRAP_S: u32 = 0x2802;
pub const GL_TEXTURE_WRAP_T: u32 = 0x2803;

pub const GL_NEAREST: u32 = 0x2600;
pub const GL_LINEAR: u32 = 0x2601;
pub const GL_REPEAT: u32 = 0x2901;
pub const GL_CLAMP_TO_EDGE: u32 = 0x812F;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GlesFuncId {
    // EGL Core
    EglGetDisplay = 1,
    EglInitialize = 2,
    EglChooseConfig = 3,
    EglCreateWindowSurface = 4,
    EglCreateContext = 5,
    EglMakeCurrent = 6,
    EglSwapBuffers = 7,
    EglGetError = 8,
    EglTerminate = 9,
    EglQueryString = 10,
    EglCreatePbufferSurface = 11,
    EglDestroySurface = 12,
    EglDestroyContext = 13,
    EglGetCurrentContext = 14,
    EglGetCurrentSurface = 15,
    EglGetCurrentDisplay = 16,
    EglReleaseThread = 17,
    EglGetProcAddress = 18,
    EglGetConfigAttrib = 19,

    // GLES State & Clear
    GlClearColor = 20,
    GlClear = 21,
    GlViewport = 22,
    GlEnable = 23,
    GlDisable = 24,
    EglQuerySurface = 25,
    GlBlendFunc = 26,
    GlDepthFunc = 27,
    GlCullFace = 28,
    GlFrontFace = 29,

    // GLES Shaders & Programs
    GlCreateShader = 30,
    GlShaderSource = 31,
    GlCompileShader = 32,
    GlGetShaderiv = 33,
    GlCreateProgram = 34,
    GlAttachShader = 35,
    GlLinkProgram = 36,
    GlGetProgramiv = 37,
    GlUseProgram = 38,
    GlDeleteShader = 39,

    // GLES Buffers & Drawing
    GlGenBuffers = 40,
    GlBindBuffer = 41,
    GlBufferData = 42,
    GlEnableVertexAttribArray = 43,
    GlVertexAttribPointer = 44,
    GlDrawArrays = 45,
    GlDrawElements = 46,
    GlDeleteBuffers = 47,
    GlDisableVertexAttribArray = 48,
    GlDeleteProgram = 49,

    // GLES Textures & Framebuffers
    GlGenTextures = 50,
    GlBindTexture = 51,
    GlTexImage2D = 52,
    GlTexParameteri = 53,
    GlActiveTexture = 54,
    GlGenFramebuffers = 55,
    GlBindFramebuffer = 56,
    GlFramebufferTexture2D = 57,
    GlCheckFramebufferStatus = 58,
    GlDeleteTextures = 59,

    // GLES Queries & Uniforms
    GlGetString = 60,
    GlGetUniformLocation = 61,
    GlUniform1i = 62,
    GlUniform4f = 63,
    GlGetError = 64,
    GlGetShaderInfoLog = 65,
    GlGetProgramInfoLog = 66,
    GlGetAttribLocation = 67,
    GlUniform1f = 68,
    GlUniform2f = 69,

    // EGL KHR Sync Fences
    EglCreateSyncKHR = 70,
    EglClientWaitSyncKHR = 71,
    EglDestroySyncKHR = 72,
    EglGetSyncAttribKHR = 73,
    EglWaitSyncKHR = 74,
    GlUniform3f = 75,
    GlUniformMatrix4fv = 76,
    GlClearDepthf = 77,
    GlDepthMask = 78,
    GlColorMask = 79,

    // GLES 1.1 Fixed-Function Pipeline (Stage 102)
    GlMatrixMode                            = 80,
    GlLoadIdentity                          = 81,
    GlLoadMatrixf                           = 82,
    GlPushMatrix                            = 83,
    GlPopMatrix                             = 84,
    GlOrthof                                = 85,
    GlFrustumf                              = 86,
    GlTranslatef                            = 87,
    GlScalef                                = 88,
    GlRotatef                               = 89,
    GlEnableClientState                     = 90,
    GlDisableClientState                    = 91,
    GlVertexPointer                         = 92,
    GlColorPointer                          = 93,
    GlTexCoordPointer                       = 94,
    GlNormalPointer                         = 95,
    GlAlphaFunc                             = 96,
    GlColor4f                               = 97,
    GlColor4ub                              = 98,
    GlClientActiveTexture                   = 99,
    GlShadeModel                            = 100,
    GlTexEnvf                               = 101,
    GlTexEnvi                               = 102,
    GlLightf                                = 103,
    GlLightfv                               = 104,
    GlMaterialf                             = 105,
    GlMaterialfv                            = 106,
    GlFogf                                  = 107,
    GlFogfv                                 = 108,
    GlUniform2fv                            = 109,
    GlUniform3fv                            = 110,
    GlUniform4fv                            = 111,
    GlDeleteFramebuffers                    = 112,
    GlScissor                               = 113,
    GlGetIntegerv                           = 114,
    GlPixelStorei                           = 115,
    GlGetFloatv                             = 116,
    GlIsEnabled                             = 117,
    GlIsTexture                             = 118,
    GlLineWidth                             = 119,
    GlMultMatrixf                           = 120,
    GlPointSize                             = 121,
    GlPointSizePointerOES                   = 122,
    GlReadPixels                            = 123,
    GlBindAttribLocation                    = 124,
    GlCompressedTexImage2D                  = 125,
    GlGenerateMipmap                        = 126,
    GlMapBufferOES                          = 127,
    GlUnmapBufferOES                        = 128,
    GlMapBufferRange                        = 129,
    GlGetUniformBlockIndex                  = 130,
    GlGetActiveUniformBlockiv               = 131,
    GlGetActiveUniformBlockName             = 132,
    GlGetActiveUniformsiv                   = 133,
    GlGetFixedv                             = 134,
    GlUnsupportedExtensionStub              = 135,
    GlGenVertexArrays                       = 136,
    GlDeleteVertexArrays                    = 137,
    GlBindVertexArray                       = 138,
    GlGetStringi                            = 139,
    GlVertexAttribIPointer                  = 140,
    GlDrawArraysInstanced                   = 141,
    GlDrawElementsInstanced                 = 142,
    GlFlushMappedBufferRange                = 143,
    GlGetBufferPointerv                     = 144,
    GlTexSubImage2D                         = 145,
    GlCompressedTexSubImage2D               = 146,
    GlCopyTexImage2D                        = 147,
    GlTexStorage2D                          = 148,
    GlTexImage3D                            = 149,
    GlCompressedTexImage3D                  = 150,
    GlGetProgramBinary                      = 151,
    GlProgramBinary                         = 152,
    GlDrawElementsBaseVertexOES             = 153,
    GlDrawElementsInstancedBaseVertexOES    = 154,
    GlCreateShaderProgramv                  = 155,
    GlBlitFramebuffer                       = 156,
    GlDrawBuffers                           = 157,
    GlFenceSync                             = 158,
    GlDeleteSync                            = 159,
    GlGetVertexAttribPointerv               = 160,
    GlIsVertexArray                         = 161,
    GlTransformFeedbackVaryings             = 162,
    GlGetUniformIndices                     = 163,
    GlMultiDrawElementsEXT                  = 164,
    GlExtGetBufferPointervQCOM              = 165,
    GlGenQueriesEXT                         = 166,
    GlDeleteQueriesEXT                      = 167,
    GlBeginQueryEXT                         = 168,
    GlEndQueryEXT                           = 169,
    GlGetQueryObjectui64vEXT                = 170,
    GlDiscardFramebufferEXT                 = 171,
    GlCopyImageSubDataOES                   = 172,
    GlPatchParameteriOES                    = 173,
    GlBlendBarrierKHR                       = 174,
    GlDebugMessageControlKHR                = 175,
    GlDebugMessageInsertKHR                 = 176,
    GlDebugMessageCallbackKHR               = 177,
    GlObjectLabelKHR                        = 178,
    GlPushDebugGroupKHR                     = 179,
    GlPopDebugGroupKHR                      = 180,
    EglGetConfigs                           = 181,
    EglQueryContext                         = 182,
    GlBlendFuncSeparate                     = 183,
    GlBlendEquation                         = 184,
    GlBlendEquationSeparate                 = 185,
}

impl GlesFuncId {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::EglGetDisplay),
            2 => Some(Self::EglInitialize),
            3 => Some(Self::EglChooseConfig),
            4 => Some(Self::EglCreateWindowSurface),
            5 => Some(Self::EglCreateContext),
            6 => Some(Self::EglMakeCurrent),
            7 => Some(Self::EglSwapBuffers),
            8 => Some(Self::EglGetError),
            9 => Some(Self::EglTerminate),
            10 => Some(Self::EglQueryString),
            11 => Some(Self::EglCreatePbufferSurface),
            12 => Some(Self::EglDestroySurface),
            13 => Some(Self::EglDestroyContext),
            14 => Some(Self::EglGetCurrentContext),
            15 => Some(Self::EglGetCurrentSurface),
            16 => Some(Self::EglGetCurrentDisplay),
            17 => Some(Self::EglReleaseThread),
            18 => Some(Self::EglGetProcAddress),
            19 => Some(Self::EglGetConfigAttrib),

            20 => Some(Self::GlClearColor),
            21 => Some(Self::GlClear),
            22 => Some(Self::GlViewport),
            23 => Some(Self::GlEnable),
            24 => Some(Self::GlDisable),
            25 => Some(Self::EglQuerySurface),
            26 => Some(Self::GlBlendFunc),
            27 => Some(Self::GlDepthFunc),
            28 => Some(Self::GlCullFace),
            29 => Some(Self::GlFrontFace),

            30 => Some(Self::GlCreateShader),
            31 => Some(Self::GlShaderSource),
            32 => Some(Self::GlCompileShader),
            33 => Some(Self::GlGetShaderiv),
            34 => Some(Self::GlCreateProgram),
            35 => Some(Self::GlAttachShader),
            36 => Some(Self::GlLinkProgram),
            37 => Some(Self::GlGetProgramiv),
            38 => Some(Self::GlUseProgram),
            39 => Some(Self::GlDeleteShader),

            40 => Some(Self::GlGenBuffers),
            41 => Some(Self::GlBindBuffer),
            42 => Some(Self::GlBufferData),
            43 => Some(Self::GlEnableVertexAttribArray),
            44 => Some(Self::GlVertexAttribPointer),
            45 => Some(Self::GlDrawArrays),
            46 => Some(Self::GlDrawElements),
            47 => Some(Self::GlDeleteBuffers),
            48 => Some(Self::GlDisableVertexAttribArray),
            49 => Some(Self::GlDeleteProgram),

            50 => Some(Self::GlGenTextures),
            51 => Some(Self::GlBindTexture),
            52 => Some(Self::GlTexImage2D),
            53 => Some(Self::GlTexParameteri),
            54 => Some(Self::GlActiveTexture),
            55 => Some(Self::GlGenFramebuffers),
            56 => Some(Self::GlBindFramebuffer),
            57 => Some(Self::GlFramebufferTexture2D),
            58 => Some(Self::GlCheckFramebufferStatus),
            59 => Some(Self::GlDeleteTextures),

            60 => Some(Self::GlGetString),
            61 => Some(Self::GlGetUniformLocation),
            62 => Some(Self::GlUniform1i),
            63 => Some(Self::GlUniform4f),
            64 => Some(Self::GlGetError),
            65 => Some(Self::GlGetShaderInfoLog),
            66 => Some(Self::GlGetProgramInfoLog),
            67 => Some(Self::GlGetAttribLocation),
            68 => Some(Self::GlUniform1f),
            69 => Some(Self::GlUniform2f),

            70 => Some(Self::EglCreateSyncKHR),
            71 => Some(Self::EglClientWaitSyncKHR),
            72 => Some(Self::EglDestroySyncKHR),
            73 => Some(Self::EglGetSyncAttribKHR),
            74 => Some(Self::EglWaitSyncKHR),
            75 => Some(Self::GlUniform3f),
            76 => Some(Self::GlUniformMatrix4fv),
            77 => Some(Self::GlClearDepthf),
            78 => Some(Self::GlDepthMask),
            79 => Some(Self::GlColorMask),

            80 => Some(Self::GlMatrixMode),
            81 => Some(Self::GlLoadIdentity),
            82 => Some(Self::GlLoadMatrixf),
            83 => Some(Self::GlPushMatrix),
            84 => Some(Self::GlPopMatrix),
            85 => Some(Self::GlOrthof),
            86 => Some(Self::GlFrustumf),
            87 => Some(Self::GlTranslatef),
            88 => Some(Self::GlScalef),
            89 => Some(Self::GlRotatef),
            90 => Some(Self::GlEnableClientState),
            91 => Some(Self::GlDisableClientState),
            92 => Some(Self::GlVertexPointer),
            93 => Some(Self::GlColorPointer),
            94 => Some(Self::GlTexCoordPointer),
            95 => Some(Self::GlNormalPointer),
            96 => Some(Self::GlAlphaFunc),
            97 => Some(Self::GlColor4f),
            98 => Some(Self::GlColor4ub),
            99 => Some(Self::GlClientActiveTexture),
            100 => Some(Self::GlShadeModel),
            101 => Some(Self::GlTexEnvf),
            102 => Some(Self::GlTexEnvi),
            103 => Some(Self::GlLightf),
            104 => Some(Self::GlLightfv),
            105 => Some(Self::GlMaterialf),
            106 => Some(Self::GlMaterialfv),
            107 => Some(Self::GlFogf),
            108 => Some(Self::GlFogfv),
            109 => Some(Self::GlUniform2fv),
            110 => Some(Self::GlUniform3fv),
            111 => Some(Self::GlUniform4fv),
            112 => Some(Self::GlDeleteFramebuffers),
            113 => Some(Self::GlScissor),
            114 => Some(Self::GlGetIntegerv),
            115 => Some(Self::GlPixelStorei),
            116 => Some(Self::GlGetFloatv),
            117 => Some(Self::GlIsEnabled),
            118 => Some(Self::GlIsTexture),
            119 => Some(Self::GlLineWidth),
            120 => Some(Self::GlMultMatrixf),
            121 => Some(Self::GlPointSize),
            122 => Some(Self::GlPointSizePointerOES),
            123 => Some(Self::GlReadPixels),
            124 => Some(Self::GlBindAttribLocation),
            125 => Some(Self::GlCompressedTexImage2D),
            126 => Some(Self::GlGenerateMipmap),
            127 => Some(Self::GlMapBufferOES),
            128 => Some(Self::GlUnmapBufferOES),
            129 => Some(Self::GlMapBufferRange),
            130 => Some(Self::GlGetUniformBlockIndex),
            131 => Some(Self::GlGetActiveUniformBlockiv),
            132 => Some(Self::GlGetActiveUniformBlockName),
            133 => Some(Self::GlGetActiveUniformsiv),
            134 => Some(Self::GlGetFixedv),
            135 => Some(Self::GlUnsupportedExtensionStub),
            136 => Some(Self::GlGenVertexArrays),
            137 => Some(Self::GlDeleteVertexArrays),
            138 => Some(Self::GlBindVertexArray),
            139 => Some(Self::GlGetStringi),
            140 => Some(Self::GlVertexAttribIPointer),
            141 => Some(Self::GlDrawArraysInstanced),
            142 => Some(Self::GlDrawElementsInstanced),
            143 => Some(Self::GlFlushMappedBufferRange),
            144 => Some(Self::GlGetBufferPointerv),
            145 => Some(Self::GlTexSubImage2D),
            146 => Some(Self::GlCompressedTexSubImage2D),
            147 => Some(Self::GlCopyTexImage2D),
            148 => Some(Self::GlTexStorage2D),
            149 => Some(Self::GlTexImage3D),
            150 => Some(Self::GlCompressedTexImage3D),
            151 => Some(Self::GlGetProgramBinary),
            152 => Some(Self::GlProgramBinary),
            153 => Some(Self::GlDrawElementsBaseVertexOES),
            154 => Some(Self::GlDrawElementsInstancedBaseVertexOES),
            155 => Some(Self::GlCreateShaderProgramv),
            156 => Some(Self::GlBlitFramebuffer),
            157 => Some(Self::GlDrawBuffers),
            158 => Some(Self::GlFenceSync),
            159 => Some(Self::GlDeleteSync),
            160 => Some(Self::GlGetVertexAttribPointerv),
            161 => Some(Self::GlIsVertexArray),
            162 => Some(Self::GlTransformFeedbackVaryings),
            163 => Some(Self::GlGetUniformIndices),
            164 => Some(Self::GlMultiDrawElementsEXT),
            165 => Some(Self::GlExtGetBufferPointervQCOM),
            166 => Some(Self::GlGenQueriesEXT),
            167 => Some(Self::GlDeleteQueriesEXT),
            168 => Some(Self::GlBeginQueryEXT),
            169 => Some(Self::GlEndQueryEXT),
            170 => Some(Self::GlGetQueryObjectui64vEXT),
            171 => Some(Self::GlDiscardFramebufferEXT),
            172 => Some(Self::GlCopyImageSubDataOES),
            173 => Some(Self::GlPatchParameteriOES),
            174 => Some(Self::GlBlendBarrierKHR),
            175 => Some(Self::GlDebugMessageControlKHR),
            176 => Some(Self::GlDebugMessageInsertKHR),
            177 => Some(Self::GlDebugMessageCallbackKHR),
            178 => Some(Self::GlObjectLabelKHR),
            179 => Some(Self::GlPushDebugGroupKHR),
            180 => Some(Self::GlPopDebugGroupKHR),
            181 => Some(Self::EglGetConfigs),
            182 => Some(Self::EglQueryContext),
            183 => Some(Self::GlBlendFuncSeparate),
            184 => Some(Self::GlBlendEquation),
            185 => Some(Self::GlBlendEquationSeparate),

            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedBufferState {
    pub target: u32,
    pub buffer_id: u32,
    pub guest_addr: u32,
    pub capacity: u32,
    pub offset: usize,
    pub length: usize,
    pub writable: bool,
    pub flush_explicit: bool,
}

/// Returns the expected element count written by `glGetIntegerv`, `glGetFloatv`,
/// or `glGetFixedv` for `pname`. Covers matrix-sized and bounding-box queries so
/// guest buffer range checks cannot under-allocate.
pub fn gl_get_value_count(pname: u32) -> usize {
    match pname {
        0x0BA6 | 0x0BA7 | 0x0BA8 => 16, // GL_MODELVIEW/PROJECTION/TEXTURE_MATRIX
        0x898D | 0x898E | 0x898F => 16, // OES_matrix_get *_FLOAT_AS_INT_BITS_OES
        0x92BE => 8,                    // GL_PRIMITIVE_BOUNDING_BOX
        _ => 4,
    }
}

/// Concatenates `glShaderSource` string slices into one contiguous UTF-8 buffer
/// so mobile drivers never stumble over fragmented string arrays.
pub fn join_shader_sources(
    mem: &impl Memory,
    count: i32,
    string_arr_ptr: GuestAddr,
    length_addr: u32,
) -> Result<Option<Vec<u8>>, MemoryError> {
    if count <= 0 || string_arr_ptr.as_u32() == 0 {
        return Ok(None);
    }
    let mut joined = Vec::new();
    let len_ptr = GuestAddr::new(length_addr);
    for i in 0..(count as u32) {
        let gstr = mem.read_u32(string_arr_ptr.add(i * 4))?;
        if gstr == 0 {
            continue;
        }
        let part_len = if length_addr != 0 {
            mem.read_u32(len_ptr.add(i * 4))? as i32
        } else {
            -1
        };
        if part_len >= 0 {
            let n = (part_len as usize).min(1024 * 1024);
            let mut buf = vec![0u8; n];
            mem.read_bytes(GuestAddr::new(gstr), &mut buf)?;
            joined.extend_from_slice(&buf);
        } else {
            let mut cur = GuestAddr::new(gstr);
            for _ in 0..(1024 * 1024) {
                let b = mem.read_u8(cur)?;
                if b == 0 {
                    break;
                }
                joined.push(b);
                cur = cur.add(1);
            }
        }
    }
    Ok(Some(joined))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawCallRecord {
    pub mode: u32,
    pub first: i32,
    pub count: i32,
    pub texture: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    Window,
    Pbuffer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EglSurfaceState {
    pub surface_id: u32,
    pub kind: SurfaceKind,
    pub native_window: u32,
    pub width: u32,
    pub height: u32,
    pub texture_format: u32,
    pub texture_target: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextureState {
    pub id: u32,
    pub target: u32,
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub min_filter: u32,
    pub mag_filter: u32,
    pub wrap_s: u32,
    pub wrap_t: u32,
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferState {
    pub id: u32,
    pub target: u32,
    pub size: usize,
    pub usage: u32,
    pub data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFenceState {
    pub sync_id: u32,
    pub sync_type: u32,
    pub status: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGroup {
    pub group_id: u32,
    pub textures: HashMap<u32, TextureState>,
    pub buffers: HashMap<u32, BufferState>,
    pub sync_fences: HashMap<u32, SyncFenceState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EglContextState {
    pub context_id: u32,
    pub share_group_id: u32,
    pub client_version: u32,
    pub bound_texture_2d: u32,
    pub bound_array_buffer: u32,
    pub bound_element_array_buffer: u32,
    pub bound_framebuffer: u32,
    pub active_texture_unit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadEglBinding {
    pub context_id: u32,
    pub draw_surface: u32,
    pub read_surface: u32,
}

/// Provides EGL & OpenGL ES 2.0 / 3.0 Passthrough Stubs for 32-bit guest applications
pub struct GlesBridge {
    pub stub_base: GuestAddr,
    pub symbol_table: HashMap<String, GuestAddr>,
    pub string_heap: GuestAddr,
    pub string_heap_limit: GuestAddr,

    // Execution statistics & state
    pub draw_calls: std::collections::VecDeque<DrawCallRecord>,
    pub total_draw_calls: u64,
    pub clear_color: [f32; 4],
    pub viewport: [i32; 4],
    pub next_resource_id: u32,
    pub active_program: u32,
    pub swap_count: u64,

    // EGL Hardware Surface & Context Binding
    pub egl_surfaces: HashMap<u32, EglSurfaceState>,
    pub egl_contexts: HashMap<u32, EglContextState>,
    pub share_groups: HashMap<u32, ShareGroup>,
    pub thread_bindings: HashMap<u32, ThreadEglBinding>,
    pub sync_fences: HashMap<u32, SyncFenceState>,
    pub next_share_group_id: u32,
    pub last_egl_error: u32,

    pub active_draw_surface: u32,
    pub active_read_surface: u32,
    pub active_context: u32,
    pub bound_native_window: u32,

    // GLES 1.1 Fixed-Function Pipeline state
    pub matrix_mode: u32,
    pub client_states: u32,
    pub client_active_texture: u32,
    pub current_texture_2d: u32,

    // Hardware Android host bridge & 64-bit handle translation
    pub host: HostBridge,
    pub host_window_ptr: usize,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    host_egl_handles: HashMap<u32, u64>,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    next_egl_handle: u32,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    host_gl_strings: HashMap<u32, u32>,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    host_egl_strings: HashMap<u32, u32>,
    fallback_array_buffer: u32,
    fallback_element_buffer: u32,
    pub fallback_pixel_pack_buffer: u32,
    pub fallback_pixel_unpack_buffer: u32,
    pub glcheck_enabled: bool,
    pub glcheck_errors: std::collections::VecDeque<(String, u32)>,
    pub guest_debug_callback: u32,
    pub guest_debug_user_param: u32,
    pub next_query_id: u32,
    buffer_sizes: HashMap<(u32, u32), usize>,
    mapped_buffers: HashMap<(u32, u32), MappedBufferState>,
    staging_free: Vec<(u32, u32)>,
    staging_region: Option<(u32, u32)>,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    host_extensions_cache: Option<String>,
    egl_proc_misses_first: Vec<String>,
    egl_proc_misses_last: std::collections::VecDeque<String>,
    egl_proc_miss_count: usize,
    host_gl_indexed_strings: HashMap<(u32, u32), u32>,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    host_fn_cache: [usize; 187],
    current_vao: u32,
    next_vao_id: u32,
    vaos: std::collections::HashSet<u32>,
}

impl GlesBridge {
    pub fn new(stub_base: GuestAddr, string_heap: GuestAddr) -> Self {
        let mut bridge = Self {
            stub_base,
            symbol_table: HashMap::new(),
            string_heap,
            string_heap_limit: string_heap.add(0x10_0000),
            draw_calls: std::collections::VecDeque::with_capacity(64),
            total_draw_calls: 0,
            clear_color: [0.0; 4],
            viewport: [0; 4],
            next_resource_id: 1,
            active_program: 0,
            swap_count: 0,
            egl_surfaces: HashMap::new(),
            egl_contexts: HashMap::new(),
            share_groups: HashMap::new(),
            thread_bindings: HashMap::new(),
            sync_fences: HashMap::new(),
            next_share_group_id: 1,
            last_egl_error: EGL_SUCCESS,
            active_draw_surface: 0,
            active_read_surface: 0,
            active_context: 0,
            bound_native_window: 0,
            matrix_mode: 0x1700, // GL_MODELVIEW
            client_states: 0,
            client_active_texture: 0x84C0, // GL_TEXTURE0
            current_texture_2d: 0,
            host: HostBridge::new(),
            host_window_ptr: 0,
            host_egl_handles: HashMap::new(),
            next_egl_handle: 0x1001,
            host_gl_strings: HashMap::new(),
            host_egl_strings: HashMap::new(),
            fallback_array_buffer: 0,
            fallback_element_buffer: 0,
            fallback_pixel_pack_buffer: 0,
            fallback_pixel_unpack_buffer: 0,
            glcheck_enabled: std::env::var("WALZER32_GLCHECK")
                .is_ok_and(|v| !v.is_empty() && v != "0"),
            glcheck_errors: std::collections::VecDeque::new(),
            guest_debug_callback: 0,
            guest_debug_user_param: 0,
            next_query_id: 1,
            buffer_sizes: HashMap::new(),
            mapped_buffers: HashMap::new(),
            staging_free: Vec::new(),
            staging_region: None,
            host_extensions_cache: None,
            egl_proc_misses_first: Vec::new(),
            egl_proc_misses_last: std::collections::VecDeque::new(),
            egl_proc_miss_count: 0,
            host_gl_indexed_strings: HashMap::new(),
            host_fn_cache: [0; 187],
            current_vao: 0,
            next_vao_id: 1,
            vaos: std::collections::HashSet::new(),
        };

        bridge.register_known_symbols();
        bridge
    }

    #[cfg(target_os = "android")]
    #[inline]
    fn resolve_host_cached(&mut self, slot: usize, sym: &str) -> Option<RawFnPtr> {
        let cached = self.host_fn_cache[slot];
        if cached == 1 {
            return None;
        }
        if cached != 0 {
            return Some(cached as RawFnPtr);
        }
        match self.host.resolve(sym) {
            Some(fp) => {
                self.host_fn_cache[slot] = fp as usize;
                Some(fp)
            }
            None => {
                self.host_fn_cache[slot] = 1;
                None
            }
        }
    }

    pub fn resolve_host_symbol(&mut self, name: &str) -> Option<RawFnPtr> {
        self.host.resolve(name)
    }

    pub fn egl_proc_misses(&self) -> (usize, &[String], &std::collections::VecDeque<String>) {
        (
            self.egl_proc_miss_count,
            &self.egl_proc_misses_first,
            &self.egl_proc_misses_last,
        )
    }

    fn record_egl_proc_miss(&mut self, name: &str) {
        self.egl_proc_miss_count = self.egl_proc_miss_count.saturating_add(1);
        if self.egl_proc_misses_first.len() < 8 {
            self.egl_proc_misses_first.push(name.to_string());
        } else {
            if self.egl_proc_misses_last.len() == 8 {
                self.egl_proc_misses_last.pop_front();
            }
            self.egl_proc_misses_last.push_back(name.to_string());
        }
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn register_host_egl_handle(&mut self, host_val: usize) -> u32 {
        if host_val == 0 {
            return 0;
        }
        let host_u64 = host_val as u64;
        for (&guest_id, &mapped) in &self.host_egl_handles {
            if mapped == host_u64 {
                return guest_id;
            }
        }
        let id = self.next_egl_handle;
        self.next_egl_handle = self.next_egl_handle.wrapping_add(1).max(0x1001);
        self.host_egl_handles.insert(id, host_u64);
        id
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn resolve_host_egl_handle(&self, guest_id: u32) -> usize {
        if guest_id == 0 {
            return 0;
        }
        self.host_egl_handles
            .get(&guest_id)
            .copied()
            .unwrap_or(guest_id as u64) as usize
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn read_egl_attribs(&self, mem: &impl Memory, attrib_ptr: GuestAddr) -> Result<Vec<i32>, MemoryError> {
        let mut attribs = Vec::new();
        if attrib_ptr.as_u32() == 0 {
            attribs.push(EGL_NONE as i32);
            return Ok(attribs);
        }
        let mut cur = attrib_ptr;
        for _ in 0..64 {
            let key = mem.read_u32(cur)?;
            attribs.push(key as i32);
            if key == EGL_NONE {
                return Ok(attribs);
            }
            let val = mem.read_u32(cur.add(4))?;
            attribs.push(val as i32);
            cur = cur.add(8);
        }
        attribs.push(EGL_NONE as i32);
        Ok(attribs)
    }

    fn read_guest_cstring(&self, mem: &impl Memory, ptr: GuestAddr) -> Result<String, MemoryError> {
        walzer32_core::read_guest_cstring(mem, ptr, 4096)
    }

    #[inline]
    fn record_draw_call(&mut self, mode: u32, first: i32, count: i32) {
        self.total_draw_calls += 1;
        if self.draw_calls.len() >= 64 {
            self.draw_calls.pop_front();
        }
        self.draw_calls.push_back(DrawCallRecord {
            mode,
            first,
            count,
            texture: self.current_texture_2d,
        });
    }

    fn alloc_guest_string(&mut self, mem: &mut impl Memory, bytes_with_nul: &[u8]) -> Result<u32, MemoryError> {
        let len_u32 = match u32::try_from(bytes_with_nul.len()) {
            Ok(v) => v,
            Err(_) => return Ok(0),
        };
        let needed = if bytes_with_nul.ends_with(&[0]) {
            len_u32
        } else {
            match len_u32.checked_add(1) {
                Some(v) => v,
                None => return Ok(0),
            }
        };
        let Some(aligned) = needed.checked_add(3).map(|v| v & !3) else {
            return Ok(0);
        };
        let Some(end) = self.string_heap.as_u32().checked_add(aligned) else {
            return Ok(0);
        };
        if end > self.string_heap_limit.as_u32() {
            return Ok(0);
        }
        let addr = self.string_heap;
        mem.write_bytes(addr, bytes_with_nul)?;
        if !bytes_with_nul.ends_with(&[0]) {
            mem.write_u8(addr.add(len_u32), 0)?;
        }
        self.string_heap = GuestAddr::new(end);
        Ok(addr.as_u32())
    }

    /// Configures a dedicated guest memory range for `glMapBufferOES`/`glMapBufferRange`
    /// staging cells (optional; falls back to the capped `string_heap` slice).
    pub fn set_staging_region(&mut self, base: GuestAddr, size: u32) {
        self.staging_region = Some((base.as_u32(), base.as_u32().saturating_add(size)));
        self.staging_free.clear();
    }

    fn alloc_staging(&mut self, size: usize) -> Option<(u32, u32)> {
        const MAX_STAGING_BYTES: usize = 256 * 1024;
        if size == 0 || size > MAX_STAGING_BYTES {
            return None;
        }
        let aligned = ((size as u32) + 15) & !15;
        if let Some(pos) = self.staging_free.iter().position(|&(_, cap)| cap >= aligned) {
            return Some(self.staging_free.swap_remove(pos));
        }
        if let Some((cur, limit)) = self.staging_region.as_mut() {
            let end = cur.checked_add(aligned)?;
            if end <= *limit {
                let addr = *cur;
                *cur = end;
                return Some((addr, aligned));
            }
            return None;
        }
        let end = self.string_heap.as_u32().checked_add(aligned)?;
        if end <= self.string_heap_limit.as_u32() {
            let addr = self.string_heap.as_u32();
            self.string_heap = GuestAddr::new(end);
            return Some((addr, aligned));
        }
        None
    }

    fn free_staging(&mut self, addr: u32, cap: u32) {
        const MAX_FREE_BLOCKS: usize = 64;
        if addr == 0 || cap == 0 {
            return;
        }
        // Coalesce contiguous freed cells so repeated map/unmap cycles do not fragment
        // the staging pool or push unbounded entries onto `staging_free`.
        let mut start = addr;
        let mut size = cap;
        let mut i = 0;
        while i < self.staging_free.len() {
            let (a, c) = self.staging_free[i];
            if a.saturating_add(c) == start {
                start = a;
                size = size.saturating_add(c);
                self.staging_free.swap_remove(i);
            } else if start.saturating_add(size) == a {
                size = size.saturating_add(c);
                self.staging_free.swap_remove(i);
            } else {
                i += 1;
            }
        }
        if self.staging_free.len() < MAX_FREE_BLOCKS {
            self.staging_free.push((start, size));
        }
    }

    fn map_key(&self, cpu: &walzer32_core::CpuState, target: u32) -> (u32, (u32, u32)) {
        let group_id = self.current_share_group_id(cpu);
        let buf_id = self.current_bound_buffer(cpu, target);
        let key_id = if buf_id != 0 { buf_id } else { 0x8000_0000 | target };
        (buf_id, (group_id, key_id))
    }

    fn release_deleted_buffer_mappings(&mut self, group_id: u32, ids: &[u32]) {
        for &id in ids {
            self.buffer_sizes.remove(&(group_id, id));
            if let Some(m) = self.mapped_buffers.remove(&(group_id, id)) {
                self.free_staging(m.guest_addr, m.capacity);
            }
        }
    }

    /// Maps compressed formats that will be decoded in software to a valid
    /// RGBA immutable texture storage format so subsequent `glTexSubImage2D`
    /// RGBA uploads are accepted by the GPU driver.
    pub fn storage_format_for_compressed(internal_format: u32, driver_supports: bool) -> u32 {
        if driver_supports || crate::tex_decode::required_ext_for_compressed(internal_format).is_none() {
            return internal_format;
        }
        if crate::tex_decode::is_srgb_compressed_format(internal_format) {
            0x8C43 // GL_SRGB8_ALPHA8
        } else {
            0x8058 // GL_RGBA8
        }
    }

    #[cfg(target_os = "android")]
    fn host_supports_compressed_format(&mut self, fmt: u32) -> bool {
        match crate::tex_decode::required_ext_for_compressed(fmt) {
            Some(ext) => self.host_supports_ext(ext),
            None => true,
        }
    }

    #[cfg(target_os = "android")]
    fn storage_format_for_upload(&mut self, internal_format: u32) -> u32 {
        let supported = self.host_supports_compressed_format(internal_format);
        Self::storage_format_for_compressed(internal_format, supported)
    }

    #[cfg(target_os = "android")]
    fn sync_driver_buffer_binding(&mut self, cpu: &walzer32_core::CpuState, target: u32) -> u32 {
        let pname = match target {
            0x8892 => 0x8894u32, // GL_ARRAY_BUFFER_BINDING
            0x8893 => 0x8895u32, // GL_ELEMENT_ARRAY_BUFFER_BINDING
            _ => return self.current_bound_buffer(cpu, target),
        };
        if let Some(fp) = self.host.resolve("glGetIntegerv") {
            let gf: extern "C" fn(u32, *mut i32) = unsafe { std::mem::transmute(fp) };
            let mut bound: i32 = 0;
            gf(pname, &mut bound);
            let id = bound.max(0) as u32;
            self.record_bind_buffer(cpu, target, id);
            return id;
        }
        self.current_bound_buffer(cpu, target)
    }

    #[cfg(target_os = "android")]
    fn resolve_host_blend_fn(&mut self, cpu: &walzer32_core::CpuState, base: &str, oes: &str) -> Option<RawFnPtr> {
        let ctx_id = self.current_context_id(cpu);
        let is_es1 = self.egl_contexts.get(&ctx_id).is_some_and(|c| c.client_version == 1);
        if is_es1 {
            self.host.resolve(oes).or_else(|| self.host.resolve(base))
        } else {
            self.host.resolve(base).or_else(|| self.host.resolve(oes))
        }
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    fn guest_range_accessible(mem: &impl Memory, addr: u32, byte_len: usize) -> bool {
        if addr == 0 || byte_len == 0 {
            return false;
        }
        let Some(end_off) = (byte_len - 1).try_into().ok() else {
            return false;
        };
        let Some(last) = addr.checked_add(end_off) else {
            return false;
        };
        // Probe every 4 KiB page boundary so sparse unmapped holes in the middle fail safely.
        let mut page = addr & !0xFFF;
        let last_page = last & !0xFFF;
        loop {
            let probe = if page < addr { addr } else { page };
            if mem.read_u8(GuestAddr::new(probe)).is_err() {
                return false;
            }
            if page == last_page {
                break;
            }
            match page.checked_add(0x1000) {
                Some(next) => page = next,
                None => return false,
            }
        }
        mem.read_u8(GuestAddr::new(last)).is_ok()
    }

    #[cfg(target_os = "android")]
    fn host_supports_ext(&mut self, ext_name: &str) -> bool {
        if self.host_extensions_cache.is_none() {
            let s = self
                .host
                .resolve("glGetString")
                .map(|fp| {
                    let f: extern "C" fn(u32) -> *const c_char = unsafe { std::mem::transmute(fp) };
                    let p = f(GL_EXTENSIONS);
                    if p.is_null() {
                        String::new()
                    } else {
                        unsafe { CStr::from_ptr(p).to_string_lossy().into_owned() }
                    }
                })
                .unwrap_or_default();
            self.host_extensions_cache = Some(s);
        }
        self.host_extensions_cache
            .as_deref()
            .is_some_and(|exts| exts.split_whitespace().any(|e| e == ext_name))
    }

    fn record_bind_buffer(&mut self, cpu: &walzer32_core::CpuState, target: u32, buffer: u32) {
        if target == 0x8892 {
            self.fallback_array_buffer = buffer;
        } else if target == 0x8893 {
            self.fallback_element_buffer = buffer;
        } else if target == 0x88EB {
            self.fallback_pixel_pack_buffer = buffer;
        } else if target == 0x88EC {
            self.fallback_pixel_unpack_buffer = buffer;
        }
        let ctx_id = self.current_context_id(cpu);
        if let Some(ctx) = self.egl_contexts.get_mut(&ctx_id) {
            if target == 0x8892 {
                ctx.bound_array_buffer = buffer;
            } else if target == 0x8893 {
                ctx.bound_element_array_buffer = buffer;
            }
        }
    }

    fn current_bound_buffer(&self, cpu: &walzer32_core::CpuState, target: u32) -> u32 {
        let ctx_id = self.current_context_id(cpu);
        if let Some(ctx) = self.egl_contexts.get(&ctx_id) {
            if target == 0x8892 {
                return ctx.bound_array_buffer;
            } else if target == 0x8893 {
                return ctx.bound_element_array_buffer;
            }
        }
        if target == 0x8892 {
            self.fallback_array_buffer
        } else if target == 0x8893 {
            self.fallback_element_buffer
        } else if target == 0x88EB {
            self.fallback_pixel_pack_buffer
        } else if target == 0x88EC {
            self.fallback_pixel_unpack_buffer
        } else {
            0
        }
    }

    #[cfg(target_os = "android")]
    fn resolve_pixel_ptr_const(
        &self,
        cpu: &walzer32_core::CpuState,
        mem: &mut impl Memory,
        pbo_target: u32,
        addr: u32,
    ) -> *const c_void {
        if self.current_bound_buffer(cpu, pbo_target) != 0 {
            addr as usize as *const c_void
        } else {
            Self::guest_ptr_const(mem, addr)
        }
    }

    #[cfg(target_os = "android")]
    fn record_glcheck(&mut self, op: &str) {
        if !self.glcheck_enabled {
            return;
        }
        let err = self
            .host
            .resolve("glGetError")
            .map(|fp| unsafe { std::mem::transmute::<RawFnPtr, extern "C" fn() -> u32>(fp)() })
            .unwrap_or(0);
        if err != 0 {
            if self.glcheck_errors.len() >= 64 {
                self.glcheck_errors.pop_front();
            }
            self.glcheck_errors.push_back((op.to_string(), err));
            log_gles_warn(&format!("[glcheck] {op} -> glGetError=0x{err:04x}"));
        }
    }

    #[cfg(target_os = "android")]
    fn log_glcheck_info_log(&mut self, op: &str, obj: u32, is_program: bool) {
        if !self.glcheck_enabled {
            return;
        }
        let (iv_sym, log_sym, status_enum) = if is_program {
            ("glGetProgramiv", "glGetProgramInfoLog", 0x8B82u32) // GL_LINK_STATUS
        } else {
            ("glGetShaderiv", "glGetShaderInfoLog", 0x8B81u32) // GL_COMPILE_STATUS
        };
        let (Some(iv_fp), Some(log_fp)) = (self.host.resolve(iv_sym), self.host.resolve(log_sym)) else {
            return;
        };
        let iv_f: extern "C" fn(u32, u32, *mut i32) = unsafe { std::mem::transmute(iv_fp) };
        let log_f: extern "C" fn(u32, i32, *mut i32, *mut c_char) = unsafe { std::mem::transmute(log_fp) };
        let mut status: i32 = 1;
        iv_f(obj, status_enum, &mut status);
        if status == 0 {
            let mut buf = vec![0u8; 1024];
            let mut len: i32 = 0;
            log_f(obj, buf.len() as i32, &mut len, buf.as_mut_ptr() as *mut c_char);
            let msg = String::from_utf8_lossy(&buf[..len.clamp(0, buf.len() as i32) as usize]);
            log_gles_warn(&format!("[glcheck] {op}({obj}) failed: {msg}"));
        }
    }

    fn register_known_symbols(&mut self) {
        let symbols = [
            ("eglGetDisplay", GlesFuncId::EglGetDisplay),
            ("eglInitialize", GlesFuncId::EglInitialize),
            ("eglChooseConfig", GlesFuncId::EglChooseConfig),
            ("eglCreateWindowSurface", GlesFuncId::EglCreateWindowSurface),
            ("eglCreateContext", GlesFuncId::EglCreateContext),
            ("eglMakeCurrent", GlesFuncId::EglMakeCurrent),
            ("eglSwapBuffers", GlesFuncId::EglSwapBuffers),
            ("eglGetError", GlesFuncId::EglGetError),
            ("eglTerminate", GlesFuncId::EglTerminate),
            ("eglQueryString", GlesFuncId::EglQueryString),
            ("eglCreatePbufferSurface", GlesFuncId::EglCreatePbufferSurface),
            ("eglDestroySurface", GlesFuncId::EglDestroySurface),
            ("eglDestroyContext", GlesFuncId::EglDestroyContext),
            ("eglGetCurrentContext", GlesFuncId::EglGetCurrentContext),
            ("eglGetCurrentSurface", GlesFuncId::EglGetCurrentSurface),
            ("eglGetCurrentDisplay", GlesFuncId::EglGetCurrentDisplay),
            ("eglReleaseThread", GlesFuncId::EglReleaseThread),
            ("eglGetProcAddress", GlesFuncId::EglGetProcAddress),
            ("eglGetConfigAttrib", GlesFuncId::EglGetConfigAttrib),
            ("eglGetConfigs", GlesFuncId::EglGetConfigs),
            ("eglQueryContext", GlesFuncId::EglQueryContext),
            ("eglQuerySurface", GlesFuncId::EglQuerySurface),
            ("eglCreateSyncKHR", GlesFuncId::EglCreateSyncKHR),
            ("eglClientWaitSyncKHR", GlesFuncId::EglClientWaitSyncKHR),
            ("eglDestroySyncKHR", GlesFuncId::EglDestroySyncKHR),
            ("eglGetSyncAttribKHR", GlesFuncId::EglGetSyncAttribKHR),
            ("eglWaitSyncKHR", GlesFuncId::EglWaitSyncKHR),
            ("eglCreateSync", GlesFuncId::EglCreateSyncKHR),
            ("eglClientWaitSync", GlesFuncId::EglClientWaitSyncKHR),
            ("eglDestroySync", GlesFuncId::EglDestroySyncKHR),

            // GLES 1.1 Fixed-Function symbols
            ("glMatrixMode", GlesFuncId::GlMatrixMode),
            ("glLoadIdentity", GlesFuncId::GlLoadIdentity),
            ("glLoadMatrixf", GlesFuncId::GlLoadMatrixf),
            ("glPushMatrix", GlesFuncId::GlPushMatrix),
            ("glPopMatrix", GlesFuncId::GlPopMatrix),
            ("glOrthof", GlesFuncId::GlOrthof),
            ("glFrustumf", GlesFuncId::GlFrustumf),
            ("glTranslatef", GlesFuncId::GlTranslatef),
            ("glScalef", GlesFuncId::GlScalef),
            ("glRotatef", GlesFuncId::GlRotatef),
            ("glEnableClientState", GlesFuncId::GlEnableClientState),
            ("glDisableClientState", GlesFuncId::GlDisableClientState),
            ("glVertexPointer", GlesFuncId::GlVertexPointer),
            ("glColorPointer", GlesFuncId::GlColorPointer),
            ("glTexCoordPointer", GlesFuncId::GlTexCoordPointer),
            ("glNormalPointer", GlesFuncId::GlNormalPointer),
            ("glAlphaFunc", GlesFuncId::GlAlphaFunc),
            ("glColor4f", GlesFuncId::GlColor4f),
            ("glColor4ub", GlesFuncId::GlColor4ub),
            ("glClientActiveTexture", GlesFuncId::GlClientActiveTexture),
            ("glShadeModel", GlesFuncId::GlShadeModel),
            ("glTexEnvf", GlesFuncId::GlTexEnvf),
            ("glTexEnvi", GlesFuncId::GlTexEnvi),
            ("glLightf", GlesFuncId::GlLightf),
            ("glLightfv", GlesFuncId::GlLightfv),
            ("glMaterialf", GlesFuncId::GlMaterialf),
            ("glMaterialfv", GlesFuncId::GlMaterialfv),
            ("glFogf", GlesFuncId::GlFogf),
            ("glFogfv", GlesFuncId::GlFogfv),
            ("glClearColor", GlesFuncId::GlClearColor),
            ("glClearDepthf", GlesFuncId::GlClearDepthf),
            ("glClear", GlesFuncId::GlClear),
            ("glViewport", GlesFuncId::GlViewport),
            ("glScissor", GlesFuncId::GlScissor),
            ("glEnable", GlesFuncId::GlEnable),
            ("glDisable", GlesFuncId::GlDisable),
            ("glBlendFunc", GlesFuncId::GlBlendFunc),
            ("glBlendFuncSeparate", GlesFuncId::GlBlendFuncSeparate),
            ("glBlendFuncSeparateOES", GlesFuncId::GlBlendFuncSeparate),
            ("glBlendEquation", GlesFuncId::GlBlendEquation),
            ("glBlendEquationOES", GlesFuncId::GlBlendEquation),
            ("glBlendEquationSeparate", GlesFuncId::GlBlendEquationSeparate),
            ("glBlendEquationSeparateOES", GlesFuncId::GlBlendEquationSeparate),
            ("glDepthFunc", GlesFuncId::GlDepthFunc),
            ("glDepthMask", GlesFuncId::GlDepthMask),
            ("glColorMask", GlesFuncId::GlColorMask),
            ("glCullFace", GlesFuncId::GlCullFace),
            ("glFrontFace", GlesFuncId::GlFrontFace),
            ("glCreateShader", GlesFuncId::GlCreateShader),
            ("glDeleteShader", GlesFuncId::GlDeleteShader),
            ("glShaderSource", GlesFuncId::GlShaderSource),
            ("glCompileShader", GlesFuncId::GlCompileShader),
            ("glGetShaderiv", GlesFuncId::GlGetShaderiv),
            ("glGetShaderInfoLog", GlesFuncId::GlGetShaderInfoLog),
            ("glCreateProgram", GlesFuncId::GlCreateProgram),
            ("glDeleteProgram", GlesFuncId::GlDeleteProgram),
            ("glAttachShader", GlesFuncId::GlAttachShader),
            ("glLinkProgram", GlesFuncId::GlLinkProgram),
            ("glGetProgramiv", GlesFuncId::GlGetProgramiv),
            ("glGetProgramInfoLog", GlesFuncId::GlGetProgramInfoLog),
            ("glUseProgram", GlesFuncId::GlUseProgram),
            ("glGenBuffers", GlesFuncId::GlGenBuffers),
            ("glDeleteBuffers", GlesFuncId::GlDeleteBuffers),
            ("glBindBuffer", GlesFuncId::GlBindBuffer),
            ("glBufferData", GlesFuncId::GlBufferData),
            ("glEnableVertexAttribArray", GlesFuncId::GlEnableVertexAttribArray),
            ("glDisableVertexAttribArray", GlesFuncId::GlDisableVertexAttribArray),
            ("glVertexAttribPointer", GlesFuncId::GlVertexAttribPointer),
            ("glDrawArrays", GlesFuncId::GlDrawArrays),
            ("glDrawElements", GlesFuncId::GlDrawElements),
            ("glGenTextures", GlesFuncId::GlGenTextures),
            ("glDeleteTextures", GlesFuncId::GlDeleteTextures),
            ("glBindTexture", GlesFuncId::GlBindTexture),
            ("glTexImage2D", GlesFuncId::GlTexImage2D),
            ("glTexParameteri", GlesFuncId::GlTexParameteri),
            ("glPixelStorei", GlesFuncId::GlPixelStorei),
            ("glActiveTexture", GlesFuncId::GlActiveTexture),
            ("glGenFramebuffers", GlesFuncId::GlGenFramebuffers),
            ("glDeleteFramebuffers", GlesFuncId::GlDeleteFramebuffers),
            ("glBindFramebuffer", GlesFuncId::GlBindFramebuffer),
            ("glFramebufferTexture2D", GlesFuncId::GlFramebufferTexture2D),
            ("glCheckFramebufferStatus", GlesFuncId::GlCheckFramebufferStatus),
            ("glGetString", GlesFuncId::GlGetString),
            ("glGetIntegerv", GlesFuncId::GlGetIntegerv),
            ("glGetUniformLocation", GlesFuncId::GlGetUniformLocation),
            ("glGetAttribLocation", GlesFuncId::GlGetAttribLocation),
            ("glUniform1i", GlesFuncId::GlUniform1i),
            ("glUniform1f", GlesFuncId::GlUniform1f),
            ("glUniform2f", GlesFuncId::GlUniform2f),
            ("glUniform3f", GlesFuncId::GlUniform3f),
            ("glUniform4f", GlesFuncId::GlUniform4f),
            ("glUniform2fv", GlesFuncId::GlUniform2fv),
            ("glUniform3fv", GlesFuncId::GlUniform3fv),
            ("glUniform4fv", GlesFuncId::GlUniform4fv),
            ("glUniformMatrix4fv", GlesFuncId::GlUniformMatrix4fv),
            ("glGetError", GlesFuncId::GlGetError),
            ("glGetFloatv", GlesFuncId::GlGetFloatv),
            ("glIsEnabled", GlesFuncId::GlIsEnabled),
            ("glIsTexture", GlesFuncId::GlIsTexture),
            ("glLineWidth", GlesFuncId::GlLineWidth),
            ("glMultMatrixf", GlesFuncId::GlMultMatrixf),
            ("glPointSize", GlesFuncId::GlPointSize),
            ("glPointSizePointerOES", GlesFuncId::GlPointSizePointerOES),
            ("glReadPixels", GlesFuncId::GlReadPixels),
            ("glBindAttribLocation", GlesFuncId::GlBindAttribLocation),
            ("glCompressedTexImage2D", GlesFuncId::GlCompressedTexImage2D),
            ("glGenerateMipmap", GlesFuncId::GlGenerateMipmap),
            ("glGenerateMipmapOES", GlesFuncId::GlGenerateMipmap),
            ("glBindFramebufferOES", GlesFuncId::GlBindFramebuffer),
            ("glDeleteFramebuffersOES", GlesFuncId::GlDeleteFramebuffers),
            ("glGenFramebuffersOES", GlesFuncId::GlGenFramebuffers),
            ("glFramebufferTexture2DOES", GlesFuncId::GlFramebufferTexture2D),
            ("glCheckFramebufferStatusOES", GlesFuncId::GlCheckFramebufferStatus),
            ("glMapBufferOES", GlesFuncId::GlMapBufferOES),
            ("glUnmapBufferOES", GlesFuncId::GlUnmapBufferOES),
            ("glMapBufferRange", GlesFuncId::GlMapBufferRange),
            ("glGetUniformBlockIndex", GlesFuncId::GlGetUniformBlockIndex),
            ("glGetActiveUniformBlockiv", GlesFuncId::GlGetActiveUniformBlockiv),
            ("glGetActiveUniformBlockName", GlesFuncId::GlGetActiveUniformBlockName),
            ("glGetActiveUniformsiv", GlesFuncId::GlGetActiveUniformsiv),
            ("glGetFixedv", GlesFuncId::GlGetFixedv),
            ("glGenVertexArrays", GlesFuncId::GlGenVertexArrays),
            ("glGenVertexArraysOES", GlesFuncId::GlGenVertexArrays),
            ("glDeleteVertexArrays", GlesFuncId::GlDeleteVertexArrays),
            ("glDeleteVertexArraysOES", GlesFuncId::GlDeleteVertexArrays),
            ("glBindVertexArray", GlesFuncId::GlBindVertexArray),
            ("glBindVertexArrayOES", GlesFuncId::GlBindVertexArray),
            ("glGetStringi", GlesFuncId::GlGetStringi),
            ("glVertexAttribIPointer", GlesFuncId::GlVertexAttribIPointer),
            ("glDrawArraysInstanced", GlesFuncId::GlDrawArraysInstanced),
            ("glDrawElementsInstanced", GlesFuncId::GlDrawElementsInstanced),
            ("glFlushMappedBufferRange", GlesFuncId::GlFlushMappedBufferRange),
            ("glFlushMappedBufferRangeEXT", GlesFuncId::GlFlushMappedBufferRange),
            ("glMapBufferRangeEXT", GlesFuncId::GlMapBufferRange),
            ("glGetBufferPointerv", GlesFuncId::GlGetBufferPointerv),
            ("glGetBufferPointervOES", GlesFuncId::GlGetBufferPointerv),
            ("glExtGetBufferPointervQCOM", GlesFuncId::GlExtGetBufferPointervQCOM),
            ("glTexSubImage2D", GlesFuncId::GlTexSubImage2D),
            ("glCompressedTexSubImage2D", GlesFuncId::GlCompressedTexSubImage2D),
            ("glCopyTexImage2D", GlesFuncId::GlCopyTexImage2D),
            ("glTexStorage2D", GlesFuncId::GlTexStorage2D),
            ("glTexStorage2DEXT", GlesFuncId::GlTexStorage2D),
            ("glTexImage3D", GlesFuncId::GlTexImage3D),
            ("glTexImage3DOES", GlesFuncId::GlTexImage3D),
            ("glCompressedTexImage3D", GlesFuncId::GlCompressedTexImage3D),
            ("glCompressedTexImage3DOES", GlesFuncId::GlCompressedTexImage3D),
            ("glGetProgramBinary", GlesFuncId::GlGetProgramBinary),
            ("glGetProgramBinaryOES", GlesFuncId::GlGetProgramBinary),
            ("glProgramBinary", GlesFuncId::GlProgramBinary),
            ("glProgramBinaryOES", GlesFuncId::GlProgramBinary),
            ("glDrawElementsBaseVertexOES", GlesFuncId::GlDrawElementsBaseVertexOES),
            ("glDrawElementsBaseVertex", GlesFuncId::GlDrawElementsBaseVertexOES),
            ("glDrawElementsInstancedBaseVertexOES", GlesFuncId::GlDrawElementsInstancedBaseVertexOES),
            ("glDrawElementsInstancedBaseVertex", GlesFuncId::GlDrawElementsInstancedBaseVertexOES),
            ("glCreateShaderProgramv", GlesFuncId::GlCreateShaderProgramv),
            ("glCreateShaderProgramvEXT", GlesFuncId::GlCreateShaderProgramv),
            ("glBlitFramebuffer", GlesFuncId::GlBlitFramebuffer),
            ("glBlitFramebufferNV", GlesFuncId::GlBlitFramebuffer),
            ("glDrawBuffers", GlesFuncId::GlDrawBuffers),
            ("glDrawBuffersEXT", GlesFuncId::GlDrawBuffers),
            ("glFenceSync", GlesFuncId::GlFenceSync),
            ("glFenceSyncAPPLE", GlesFuncId::GlFenceSync),
            ("glDeleteSync", GlesFuncId::GlDeleteSync),
            ("glDeleteSyncAPPLE", GlesFuncId::GlDeleteSync),
            ("glGetVertexAttribPointerv", GlesFuncId::GlGetVertexAttribPointerv),
            ("glIsVertexArray", GlesFuncId::GlIsVertexArray),
            ("glIsVertexArrayOES", GlesFuncId::GlIsVertexArray),
            ("glTransformFeedbackVaryings", GlesFuncId::GlTransformFeedbackVaryings),
            ("glGetUniformIndices", GlesFuncId::GlGetUniformIndices),
            ("glMultiDrawElementsEXT", GlesFuncId::GlMultiDrawElementsEXT),
            ("glGenQueriesEXT", GlesFuncId::GlGenQueriesEXT),
            ("glDeleteQueriesEXT", GlesFuncId::GlDeleteQueriesEXT),
            ("glBeginQueryEXT", GlesFuncId::GlBeginQueryEXT),
            ("glEndQueryEXT", GlesFuncId::GlEndQueryEXT),
            ("glGetQueryObjectui64vEXT", GlesFuncId::GlGetQueryObjectui64vEXT),
            ("glDiscardFramebufferEXT", GlesFuncId::GlDiscardFramebufferEXT),
            ("glCopyImageSubDataOES", GlesFuncId::GlCopyImageSubDataOES),
            ("glPatchParameteriOES", GlesFuncId::GlPatchParameteriOES),
            ("glBlendBarrierKHR", GlesFuncId::GlBlendBarrierKHR),
            ("glDebugMessageControlKHR", GlesFuncId::GlDebugMessageControlKHR),
            ("glDebugMessageInsertKHR", GlesFuncId::GlDebugMessageInsertKHR),
            ("glDebugMessageCallbackKHR", GlesFuncId::GlDebugMessageCallbackKHR),
            ("glObjectLabelKHR", GlesFuncId::GlObjectLabelKHR),
            ("glLabelObjectEXT", GlesFuncId::GlObjectLabelKHR),
            ("glPushDebugGroupKHR", GlesFuncId::GlPushDebugGroupKHR),
            ("glPushGroupMarkerEXT", GlesFuncId::GlPushDebugGroupKHR),
            ("glPopDebugGroupKHR", GlesFuncId::GlPopDebugGroupKHR),
            ("glPopGroupMarkerEXT", GlesFuncId::GlPopDebugGroupKHR),
        ];

        for (name, id) in symbols {
            let addr = self.stub_base.add((id as u32) * 8);
            self.symbol_table.insert(name.to_string(), addr);
        }
    }

    /// Installs stub code into guest memory
    pub fn install_stubs(&self, mem: &mut impl Memory) -> Result<(), MemoryError> {
        // Derived directly from `GlesFuncId::from_u32` so every registered variant
        // automatically receives an SVC stub without maintaining a separate list.
        for id_raw in 1..=185u32 {
            let Some(id) = GlesFuncId::from_u32(id_raw) else {
                continue;
            };
            let addr = self.stub_base.add((id as u32) * 8);
            let svc_code = 0xEF00_0000 | (GLES_SVC_MAGIC | (id as u32));
            let bx_lr = 0xE12F_FF1E;

            mem.write_u32(addr, svc_code)?;
            mem.write_u32(addr.add(4), bx_lr)?;
        }
        Ok(())
    }

    /// Returns the active thread ID based on guest CP15 TLS register
    pub fn current_thread_id(&self, cpu: &walzer32_core::CpuState) -> u32 {
        let tls = cpu.tls_ptr;
        if tls != 0 {
            tls
        } else {
            1 // Default main thread ID
        }
    }

    /// Returns the context ID bound to the calling thread
    pub fn current_context_id(&self, cpu: &walzer32_core::CpuState) -> u32 {
        let tid = self.current_thread_id(cpu);
        self.thread_bindings
            .get(&tid)
            .map(|b| b.context_id)
            .unwrap_or(self.active_context)
    }

    /// Returns the share group ID of the active context
    pub fn current_share_group_id(&self, cpu: &walzer32_core::CpuState) -> u32 {
        let ctx_id = self.current_context_id(cpu);
        if let Some(ctx) = self.egl_contexts.get(&ctx_id) {
            ctx.share_group_id
        } else {
            1
        }
    }

    /// Retrieves a shared texture by ID from a given share group
    pub fn get_shared_texture(&self, group_id: u32, texture_id: u32) -> Option<&TextureState> {
        self.share_groups.get(&group_id).and_then(|g| g.textures.get(&texture_id))
    }

    /// Retrieves a shared texture by ID for a specific EGLContext
    pub fn get_shared_texture_for_context(&self, context_id: u32, texture_id: u32) -> Option<&TextureState> {
        let ctx = self.egl_contexts.get(&context_id)?;
        self.get_shared_texture(ctx.share_group_id, texture_id)
    }

    /// Handles an incoming OpenGL ES or EGL SVC call
    pub fn handle_svc(
        &mut self,
        svc_imm: u32,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        if (svc_imm & 0xFF0000) != GLES_SVC_MAGIC {
            return Ok(false);
        }

        let func_id_raw = svc_imm & 0xFFFF;
        let func_id = match GlesFuncId::from_u32(func_id_raw) {
            Some(id) => id,
            None => return Ok(false),
        };

        #[cfg(target_os = "android")]
        if self.try_handle_android(func_id, cpu, mem)? {
            return Ok(true);
        } else {
            static STUB_WARN_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            if STUB_WARN_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 40 {
                log_gles_warn(&format!(
                    "GLES stub fallback hit for {:?} (host_avail={})",
                    func_id,
                    HostBridge::available()
                ));
            }
        }

        match func_id {
            // --- EGL Core Functions ---
            GlesFuncId::EglGetDisplay => {
                cpu.set_reg(Reg::R0, 0x1000); // Valid non-zero EGLDisplay handle
            }
            GlesFuncId::EglInitialize => {
                let major_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let minor_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if major_ptr.as_u32() != 0 {
                    mem.write_u32(major_ptr, 1)?; // EGL 1.5
                }
                if minor_ptr.as_u32() != 0 {
                    mem.write_u32(minor_ptr, 5)?;
                }
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglChooseConfig => {
                let configs_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                // ARM32 AAPCS: Arguments 1..4 in R0..R3; 5th argument (num_config) is on stack [SP, #0]
                let sp = GuestAddr::new(cpu.sp());
                let num_config_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));
                if configs_ptr.as_u32() != 0 {
                    mem.write_u32(configs_ptr, 0x2001)?; // Valid EGLConfig handle
                }
                if num_config_ptr.as_u32() != 0 {
                    mem.write_u32(num_config_ptr, 1)?;
                }
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglCreateWindowSurface => {
                let native_window = cpu.reg(Reg::R2);
                let surface_id = self.next_resource_id;
                self.next_resource_id += 1;
                self.bound_native_window = native_window;
                self.egl_surfaces.insert(
                    surface_id,
                    EglSurfaceState {
                        surface_id,
                        kind: SurfaceKind::Window,
                        native_window,
                        width: 1920,
                        height: 1080,
                        texture_format: 0,
                        texture_target: 0,
                    },
                );
                cpu.set_reg(Reg::R0, surface_id);
            }
            GlesFuncId::EglCreatePbufferSurface => {
                let attrib_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let mut width = 256;
                let mut height = 256;
                let mut texture_format = 0;
                let mut texture_target = 0;

                if attrib_ptr.as_u32() != 0 {
                    let mut cur = attrib_ptr;
                    loop {
                        let attr = mem.read_u32(cur)?;
                        if attr == EGL_NONE {
                            break;
                        }
                        let val = mem.read_u32(cur.add(4))?;
                        match attr {
                            EGL_WIDTH => width = val,
                            EGL_HEIGHT => height = val,
                            EGL_TEXTURE_FORMAT => texture_format = val,
                            EGL_TEXTURE_TARGET => texture_target = val,
                            _ => {}
                        }
                        cur = cur.add(8);
                    }
                }

                let surface_id = self.next_resource_id;
                self.next_resource_id += 1;
                self.egl_surfaces.insert(
                    surface_id,
                    EglSurfaceState {
                        surface_id,
                        kind: SurfaceKind::Pbuffer,
                        native_window: 0,
                        width,
                        height,
                        texture_format,
                        texture_target,
                    },
                );
                cpu.set_reg(Reg::R0, surface_id);
            }
            GlesFuncId::EglCreateContext => {
                let share_context = cpu.reg(Reg::R2);
                let attrib_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                let mut client_version = 3;
                if attrib_ptr.as_u32() != 0 {
                    let mut cur = attrib_ptr;
                    loop {
                        let attr = mem.read_u32(cur)?;
                        if attr == EGL_NONE {
                            break;
                        }
                        let val = mem.read_u32(cur.add(4))?;
                        if attr == EGL_CONTEXT_CLIENT_VERSION {
                            client_version = val;
                        }
                        cur = cur.add(8);
                    }
                }

                // If share_context is non-null and exists, join its share group; otherwise create a new one
                let share_group_id = if share_context != 0 {
                    if let Some(shared) = self.egl_contexts.get(&share_context) {
                        shared.share_group_id
                    } else {
                        let gid = self.next_share_group_id;
                        self.next_share_group_id += 1;
                        self.share_groups.insert(
                            gid,
                            ShareGroup {
                                group_id: gid,
                                textures: HashMap::new(),
                                buffers: HashMap::new(),
                                sync_fences: HashMap::new(),
                            },
                        );
                        gid
                    }
                } else {
                    let gid = self.next_share_group_id;
                    self.next_share_group_id += 1;
                    self.share_groups.insert(
                        gid,
                        ShareGroup {
                            group_id: gid,
                            textures: HashMap::new(),
                            buffers: HashMap::new(),
                            sync_fences: HashMap::new(),
                        },
                    );
                    gid
                };

                let context_id = self.next_resource_id;
                self.next_resource_id += 1;

                self.egl_contexts.insert(
                    context_id,
                    EglContextState {
                        context_id,
                        share_group_id,
                        client_version,
                        bound_texture_2d: 0,
                        bound_array_buffer: 0,
                        bound_element_array_buffer: 0,
                        bound_framebuffer: 0,
                        active_texture_unit: 0,
                    },
                );
                cpu.set_reg(Reg::R0, context_id);
            }
            GlesFuncId::EglMakeCurrent => {
                let tid = self.current_thread_id(cpu);
                let draw = cpu.reg(Reg::R1);
                let read = cpu.reg(Reg::R2);
                let ctx = cpu.reg(Reg::R3);

                if ctx == 0 && draw == 0 && read == 0 {
                    self.thread_bindings.remove(&tid);
                    self.active_context = 0;
                    self.active_draw_surface = 0;
                    self.active_read_surface = 0;
                } else {
                    self.thread_bindings.insert(
                        tid,
                        ThreadEglBinding {
                            context_id: ctx,
                            draw_surface: draw,
                            read_surface: read,
                        },
                    );
                    self.active_draw_surface = draw;
                    self.active_read_surface = read;
                    self.active_context = ctx;
                }
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglGetCurrentContext => {
                let tid = self.current_thread_id(cpu);
                let ctx = self
                    .thread_bindings
                    .get(&tid)
                    .map(|b| b.context_id)
                    .unwrap_or(0);
                cpu.set_reg(Reg::R0, ctx);
            }
            GlesFuncId::EglGetCurrentSurface => {
                let which = cpu.reg(Reg::R0);
                let tid = self.current_thread_id(cpu);
                let surface = if which == EGL_READ {
                    self.thread_bindings
                        .get(&tid)
                        .map(|b| b.read_surface)
                        .unwrap_or(0)
                } else {
                    self.thread_bindings
                        .get(&tid)
                        .map(|b| b.draw_surface)
                        .unwrap_or(0)
                };
                cpu.set_reg(Reg::R0, surface);
            }
            GlesFuncId::EglGetCurrentDisplay => {
                cpu.set_reg(Reg::R0, 0x1000);
            }
            GlesFuncId::EglDestroySurface => {
                let surface = cpu.reg(Reg::R1);
                self.egl_surfaces.remove(&surface);
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglDestroyContext => {
                let ctx = cpu.reg(Reg::R1);
                self.egl_contexts.remove(&ctx);
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglReleaseThread => {
                let tid = self.current_thread_id(cpu);
                self.thread_bindings.remove(&tid);
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglGetProcAddress => {
                let proc_ptr = GuestAddr::new(cpu.reg(Reg::R0));
                if proc_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let name = self.read_guest_cstring(mem, proc_ptr)?;
                    if let Some(&addr) = self.symbol_table.get(name.as_str()) {
                        cpu.set_reg(Reg::R0, addr.as_u32());
                    } else {
                        self.record_egl_proc_miss(&name);
                        let fallback = if name.starts_with("gl") {
                            self.stub_base
                                .add((GlesFuncId::GlUnsupportedExtensionStub as u32) * 8)
                                .as_u32()
                        } else {
                            0
                        };
                        cpu.set_reg(Reg::R0, fallback);
                    }
                }
            }
            GlesFuncId::EglGetConfigs => {
                let configs_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let config_size = cpu.reg(Reg::R2) as i32;
                let num_config_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                if num_config_ptr.as_u32() == 0 {
                    self.last_egl_error = 0x300C; // EGL_BAD_PARAMETER
                    cpu.set_reg(Reg::R0, EGL_FALSE);
                } else if configs_ptr.as_u32() == 0 {
                    mem.write_u32(num_config_ptr, 1)?;
                    cpu.set_reg(Reg::R0, EGL_TRUE);
                } else if config_size <= 0 {
                    mem.write_u32(num_config_ptr, 0)?;
                    cpu.set_reg(Reg::R0, EGL_TRUE);
                } else {
                    mem.write_u32(configs_ptr, 1)?;
                    mem.write_u32(num_config_ptr, 1)?;
                    cpu.set_reg(Reg::R0, EGL_TRUE);
                }
            }
            GlesFuncId::EglQueryContext => {
                let ctx_id = cpu.reg(Reg::R1);
                let attr = cpu.reg(Reg::R2);
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                if let Some(ctx) = self.egl_contexts.get(&ctx_id) {
                    if val_ptr.as_u32() != 0 {
                        let val = match attr {
                            EGL_CONTEXT_CLIENT_VERSION => ctx.client_version,
                            0x3097 => 0x30A0, // EGL_CONTEXT_CLIENT_TYPE -> EGL_OPENGL_ES_API
                            _ => 0,
                        };
                        mem.write_u32(val_ptr, val)?;
                    }
                    cpu.set_reg(Reg::R0, EGL_TRUE);
                } else {
                    self.last_egl_error = 0x3006; // EGL_BAD_CONTEXT
                    cpu.set_reg(Reg::R0, EGL_FALSE);
                }
            }
            GlesFuncId::EglGetConfigAttrib | GlesFuncId::EglQuerySurface => {
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                if val_ptr.as_u32() != 0 {
                    mem.write_u32(val_ptr, 8)?;
                }
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglSwapBuffers => {
                self.swap_count += 1;
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglGetError => {
                let err = self.last_egl_error;
                self.last_egl_error = EGL_SUCCESS;
                cpu.set_reg(Reg::R0, err);
            }
            GlesFuncId::EglTerminate => {
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglQueryString => {
                let name = cpu.reg(Reg::R1);
                let string_val = match name {
                    0x308D => "OpenGL_ES\0", // EGL_CLIENT_APIS
                    0x3053 => "Google DeepMind / Walzer32\0", // EGL_VENDOR
                    0x3054 => "1.5 Walzer32 Android EGL\0", // EGL_VERSION
                    0x3055 => "EGL_KHR_image_base EGL_KHR_gl_texture_2D_image EGL_KHR_fence_sync EGL_ANDROID_native_fence_sync\0",
                    _ => "Walzer32 EGL\0",
                };
                let addr = self.alloc_guest_string(mem, string_val.as_bytes())?;
                cpu.set_reg(Reg::R0, addr);
            }

            // --- EGL KHR Sync / Fences ---
            GlesFuncId::EglCreateSyncKHR => {
                let sync_type = cpu.reg(Reg::R1);
                let sync_id = self.next_resource_id;
                self.next_resource_id += 1;

                let fence = SyncFenceState {
                    sync_id,
                    sync_type,
                    status: EGL_SIGNALED_KHR,
                };
                self.sync_fences.insert(sync_id, fence.clone());

                let group_id = self.current_share_group_id(cpu);
                if let Some(group) = self.share_groups.get_mut(&group_id) {
                    group.sync_fences.insert(sync_id, fence);
                }
                cpu.set_reg(Reg::R0, sync_id);
            }
            GlesFuncId::EglClientWaitSyncKHR => {
                let sync_id = cpu.reg(Reg::R1);
                if self.sync_fences.contains_key(&sync_id) {
                    cpu.set_reg(Reg::R0, EGL_CONDITION_SATISFIED_KHR);
                } else {
                    self.last_egl_error = EGL_BAD_PARAMETER;
                    cpu.set_reg(Reg::R0, EGL_FALSE);
                }
            }
            GlesFuncId::EglDestroySyncKHR => {
                let sync_id = cpu.reg(Reg::R1);
                self.sync_fences.remove(&sync_id);
                let group_id = self.current_share_group_id(cpu);
                if let Some(group) = self.share_groups.get_mut(&group_id) {
                    group.sync_fences.remove(&sync_id);
                }
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }
            GlesFuncId::EglGetSyncAttribKHR => {
                let sync_id = cpu.reg(Reg::R1);
                let attribute = cpu.reg(Reg::R2);
                let value_ptr = GuestAddr::new(cpu.reg(Reg::R3));

                if let Some(sync) = self.sync_fences.get(&sync_id) {
                    if attribute == EGL_SYNC_STATUS_KHR && value_ptr.as_u32() != 0 {
                        mem.write_u32(value_ptr, sync.status)?;
                    }
                    cpu.set_reg(Reg::R0, EGL_TRUE);
                } else {
                    self.last_egl_error = EGL_BAD_PARAMETER;
                    cpu.set_reg(Reg::R0, EGL_FALSE);
                }
            }
            GlesFuncId::EglWaitSyncKHR => {
                cpu.set_reg(Reg::R0, EGL_TRUE);
            }

            // --- GLES State ---
            GlesFuncId::GlClearColor => {
                let r = f32::from_bits(cpu.reg(Reg::R0));
                let g = f32::from_bits(cpu.reg(Reg::R1));
                let b = f32::from_bits(cpu.reg(Reg::R2));
                let a = f32::from_bits(cpu.reg(Reg::R3));
                self.clear_color = [r, g, b, a];
            }
            GlesFuncId::GlClear => {}
            GlesFuncId::GlViewport => {
                let x = cpu.reg(Reg::R0) as i32;
                let y = cpu.reg(Reg::R1) as i32;
                let w = cpu.reg(Reg::R2) as i32;
                let h = cpu.reg(Reg::R3) as i32;
                if w <= 0 || h <= 0 {
                    log_gles_warn(&format!(
                        "glViewport({}, {}, {}, {}) from pc=0x{:08x} lr=0x{:08x} sp=0x{:08x}",
                        x, y, w, h, cpu.pc().as_u32(), cpu.lr(), cpu.sp()
                    ));
                }
                self.viewport = [x, y, w, h];
            }
            GlesFuncId::GlEnable | GlesFuncId::GlDisable => {}

            // --- GLES Shaders & Programs ---
            GlesFuncId::GlCreateShader | GlesFuncId::GlCreateProgram => {
                let id = self.next_resource_id;
                self.next_resource_id += 1;
                cpu.set_reg(Reg::R0, id);
            }
            GlesFuncId::GlGetShaderiv | GlesFuncId::GlGetProgramiv => {
                let params_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                mem.write_u32(params_ptr, 1)?; // GL_TRUE
            }
            GlesFuncId::GlUseProgram => {
                self.active_program = cpu.reg(Reg::R0);
            }

            // --- GLES Buffers & Textures ---
            GlesFuncId::GlGenBuffers => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let group_id = self.current_share_group_id(cpu);

                for i in 0..n {
                    let id = self.next_resource_id;
                    self.next_resource_id += 1;
                    mem.write_u32(ptr.add(i * 4), id)?;

                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        group.buffers.insert(
                            id,
                            BufferState {
                                id,
                                target: 0,
                                size: 0,
                                usage: 0,
                                data: None,
                            },
                        );
                    }
                }
            }
            GlesFuncId::GlBindBuffer => {
                let target = cpu.reg(Reg::R0);
                let buffer = cpu.reg(Reg::R1);
                self.record_bind_buffer(cpu, target, buffer);
            }
            GlesFuncId::GlBufferData => {
                let target = cpu.reg(Reg::R0);
                let size = cpu.reg(Reg::R1) as usize;
                let data_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let usage = cpu.reg(Reg::R3);

                let group_id = self.current_share_group_id(cpu);
                let buffer_id = self.current_bound_buffer(cpu, target);

                if buffer_id != 0 {
                    self.buffer_sizes.insert((group_id, buffer_id), size);
                    if let Some(m) = self.mapped_buffers.remove(&(group_id, buffer_id)) {
                        self.free_staging(m.guest_addr, m.capacity);
                    }
                    let mut data = None;
                    if data_ptr.as_u32() != 0 && size > 0 {
                        let mut buf = vec![0u8; size];
                        if mem.read_bytes(data_ptr, &mut buf).is_ok() {
                            data = Some(buf);
                        }
                    }

                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        group.buffers.insert(
                            buffer_id,
                            BufferState {
                                id: buffer_id,
                                target,
                                size,
                                usage,
                                data,
                            },
                        );
                    }
                }
            }
            GlesFuncId::GlDeleteBuffers => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let group_id = self.current_share_group_id(cpu);
                if n > 0 && ptr.as_u32() != 0 {
                    let mut ids = Vec::with_capacity(n as usize);
                    for i in 0..n {
                        ids.push(mem.read_u32(ptr.add(i * 4))?);
                    }
                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        for &id in &ids {
                            group.buffers.remove(&id);
                        }
                    }
                    self.release_deleted_buffer_mappings(group_id, &ids);
                }
            }
            GlesFuncId::GlMapBufferOES => {
                let target = cpu.reg(Reg::R0);
                let access = cpu.reg(Reg::R1);
                let (buf_id, key) = self.map_key(cpu, target);
                let size = self.buffer_sizes.get(&(key.0, buf_id)).copied().unwrap_or(0);
                let Some((addr, cap)) = self.alloc_staging(size) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if let Some(prev) = self.mapped_buffers.remove(&key) {
                    self.free_staging(prev.guest_addr, prev.capacity);
                }
                let read = access == 0x88B8 || access == 0x88BA;
                let writable = access == 0x88B9 || access == 0x88BA;
                if read {
                    let group_id = self.current_share_group_id(cpu);
                    if let Some(buf) = self
                        .share_groups
                        .get(&group_id)
                        .and_then(|g| g.buffers.get(&buf_id))
                        .and_then(|b| b.data.as_deref())
                    {
                        let copy_len = buf.len().min(size);
                        mem.write_bytes(GuestAddr::new(addr), &buf[..copy_len])?;
                    }
                }
                self.mapped_buffers.insert(
                    key,
                    MappedBufferState {
                        target,
                        buffer_id: buf_id,
                        guest_addr: addr,
                        capacity: cap,
                        offset: 0,
                        length: size,
                        writable,
                        flush_explicit: false,
                    },
                );
                cpu.set_reg(Reg::R0, addr);
            }
            GlesFuncId::GlMapBufferRange => {
                let target = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let length = cpu.reg(Reg::R2) as i32;
                let access = cpu.reg(Reg::R3);
                if offset < 0 || length <= 0 {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let (buf_id, key) = self.map_key(cpu, target);
                let Some((addr, cap)) = self.alloc_staging(length as usize) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if let Some(prev) = self.mapped_buffers.remove(&key) {
                    self.free_staging(prev.guest_addr, prev.capacity);
                }
                let read = (access & 0x0001) != 0;
                let writable = (access & 0x0002) != 0;
                let flush_explicit = (access & 0x0010) != 0;
                if read {
                    let group_id = self.current_share_group_id(cpu);
                    if let Some(buf) = self
                        .share_groups
                        .get(&group_id)
                        .and_then(|g| g.buffers.get(&buf_id))
                        .and_then(|b| b.data.as_deref())
                    {
                        let start = (offset as usize).min(buf.len());
                        let end = start.saturating_add(length as usize).min(buf.len());
                        if end > start {
                            mem.write_bytes(GuestAddr::new(addr), &buf[start..end])?;
                        }
                    }
                }
                self.mapped_buffers.insert(
                    key,
                    MappedBufferState {
                        target,
                        buffer_id: buf_id,
                        guest_addr: addr,
                        capacity: cap,
                        offset: offset as usize,
                        length: length as usize,
                        writable,
                        flush_explicit,
                    },
                );
                cpu.set_reg(Reg::R0, addr);
            }
            GlesFuncId::GlUnmapBufferOES => {
                let target = cpu.reg(Reg::R0);
                let (_buf_id, key) = self.map_key(cpu, target);
                let Some(mapped) = self.mapped_buffers.remove(&key) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if mapped.writable && !mapped.flush_explicit && mapped.length > 0 {
                    let mut tmp = vec![0u8; mapped.length];
                    mem.read_bytes(GuestAddr::new(mapped.guest_addr), &mut tmp)?;
                    let group_id = self.current_share_group_id(cpu);
                    if let Some(buf_state) = self
                        .share_groups
                        .get_mut(&group_id)
                        .and_then(|g| g.buffers.get_mut(&mapped.buffer_id))
                    {
                        let data = buf_state.data.get_or_insert_with(|| vec![0u8; buf_state.size]);
                        let end = mapped.offset.saturating_add(mapped.length);
                        if data.len() < end {
                            data.resize(end, 0);
                        }
                        data[mapped.offset..end].copy_from_slice(&tmp);
                    }
                }
                self.free_staging(mapped.guest_addr, mapped.capacity);
                cpu.set_reg(Reg::R0, 1);
            }
            GlesFuncId::GlGetUniformBlockIndex => {
                cpu.set_reg(Reg::R0, 0xFFFF_FFFF); // GL_INVALID_INDEX
            }
            GlesFuncId::GlGetActiveUniformBlockiv
            | GlesFuncId::GlGetActiveUniformBlockName
            | GlesFuncId::GlGetActiveUniformsiv
            | GlesFuncId::GlGetFixedv => {
                // Stub leaves out-parameters untouched, matching GLES error/no-op semantics.
            }
            GlesFuncId::GlUnsupportedExtensionStub => {
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlGenVertexArrays => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if ptr.as_u32() != 0 {
                    for i in 0..n {
                        let id = self.next_vao_id;
                        self.next_vao_id = self.next_vao_id.wrapping_add(1).max(1);
                        self.vaos.insert(id);
                        mem.write_u32(ptr.add(i * 4), id)?;
                    }
                }
            }
            GlesFuncId::GlDeleteVertexArrays => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if ptr.as_u32() != 0 {
                    for i in 0..n {
                        let id = mem.read_u32(ptr.add(i * 4))?;
                        self.vaos.remove(&id);
                        if self.current_vao == id {
                            self.current_vao = 0;
                        }
                    }
                }
            }
            GlesFuncId::GlBindVertexArray => {
                self.current_vao = cpu.reg(Reg::R0);
            }
            GlesFuncId::GlGetStringi => {
                let name = cpu.reg(Reg::R0);
                let index = cpu.reg(Reg::R1);
                if let Some(&cached) = self.host_gl_indexed_strings.get(&(name, index)) {
                    cpu.set_reg(Reg::R0, cached);
                } else if name == GL_EXTENSIONS {
                    let exts = [
                        b"GL_OES_compressed_ETC1_RGB8_texture\0".as_slice(),
                        b"GL_IMG_texture_compression_pvrtc\0".as_slice(),
                        b"GL_EXT_texture_compression_s3tc\0".as_slice(),
                        b"GL_EXT_texture_compression_dxt1\0".as_slice(),
                    ];
                    if let Some(&bytes) = exts.get(index as usize) {
                        let addr = self.alloc_guest_string(mem, bytes)?;
                        self.host_gl_indexed_strings.insert((name, index), addr);
                        cpu.set_reg(Reg::R0, addr);
                    } else {
                        cpu.set_reg(Reg::R0, 0);
                    }
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
            }
            GlesFuncId::GlVertexAttribIPointer => {}
            GlesFuncId::GlDrawArraysInstanced => {
                let mode = cpu.reg(Reg::R0);
                let first = cpu.reg(Reg::R1) as i32;
                let count = cpu.reg(Reg::R2) as i32;
                self.record_draw_call(mode, first, count);
            }
            GlesFuncId::GlDrawElementsInstanced => {
                let mode = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                self.record_draw_call(mode, 0, count);
            }
            GlesFuncId::GlFlushMappedBufferRange => {
                let target = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let length = cpu.reg(Reg::R2) as i32;
                if offset >= 0 && length > 0 {
                    let (_buf_id, key) = self.map_key(cpu, target);
                    if let Some(mapped) = self.mapped_buffers.get(&key).copied() {
                        if mapped.writable {
                            let off = offset as usize;
                            let end = off.saturating_add(length as usize).min(mapped.length);
                            if off < end {
                                let len = end - off;
                                let mut tmp = vec![0u8; len];
                                mem.read_bytes(GuestAddr::new(mapped.guest_addr.wrapping_add(off as u32)), &mut tmp)?;
                                let group_id = self.current_share_group_id(cpu);
                                if let Some(buf_state) = self
                                    .share_groups
                                    .get_mut(&group_id)
                                    .and_then(|g| g.buffers.get_mut(&mapped.buffer_id))
                                {
                                    let dst_start = mapped.offset.saturating_add(off);
                                    let dst_end = dst_start.saturating_add(len);
                                    let data = buf_state.data.get_or_insert_with(|| vec![0u8; buf_state.size]);
                                    if data.len() < dst_end {
                                        data.resize(dst_end, 0);
                                    }
                                    data[dst_start..dst_end].copy_from_slice(&tmp);
                                }
                            }
                        }
                    }
                }
            }
            GlesFuncId::GlGetBufferPointerv | GlesFuncId::GlExtGetBufferPointervQCOM => {
                let target = cpu.reg(Reg::R0);
                let pname = cpu.reg(Reg::R1);
                let params_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if params_ptr.as_u32() != 0 && pname == 0x88BD {
                    let (_buf_id, key) = self.map_key(cpu, target);
                    let guest_addr = self.mapped_buffers.get(&key).map(|m| m.guest_addr).unwrap_or(0);
                    mem.write_u32(params_ptr, guest_addr)?;
                }
            }
            GlesFuncId::GlIsVertexArray => {
                let id = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, u32::from(self.vaos.contains(&id)));
            }
            GlesFuncId::GlGenQueriesEXT => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if ptr.as_u32() != 0 {
                    for i in 0..n {
                        let id = self.next_query_id;
                        self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
                        mem.write_u32(ptr.add(i * 4), id)?;
                    }
                }
            }
            GlesFuncId::GlGetQueryObjectui64vEXT => {
                let params = GuestAddr::new(cpu.reg(Reg::R2));
                if params.as_u32() != 0 {
                    mem.write_u32(params, 0)?;
                    mem.write_u32(params.add(4), 0)?;
                }
            }
            GlesFuncId::GlGetProgramBinary => {
                let len_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if len_ptr.as_u32() != 0 {
                    mem.write_u32(len_ptr, 0)?;
                }
            }
            GlesFuncId::GlGetVertexAttribPointerv => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if ptr.as_u32() != 0 {
                    mem.write_u32(ptr, 0)?;
                }
            }
            GlesFuncId::GlFenceSync => {
                let id = self.next_resource_id;
                self.next_resource_id += 1;
                cpu.set_reg(Reg::R0, id);
            }
            GlesFuncId::GlCreateShaderProgramv => {
                let id = self.next_resource_id;
                self.next_resource_id += 1;
                cpu.set_reg(Reg::R0, id);
            }
            GlesFuncId::GlDebugMessageCallbackKHR => {
                // Never expose a guest callback address as a native host function pointer.
                self.guest_debug_callback = cpu.reg(Reg::R0);
                self.guest_debug_user_param = cpu.reg(Reg::R1);
            }
            GlesFuncId::GlTexSubImage2D
            | GlesFuncId::GlCompressedTexSubImage2D
            | GlesFuncId::GlCopyTexImage2D
            | GlesFuncId::GlTexStorage2D
            | GlesFuncId::GlTexImage3D
            | GlesFuncId::GlCompressedTexImage3D
            | GlesFuncId::GlProgramBinary
            | GlesFuncId::GlDrawElementsBaseVertexOES
            | GlesFuncId::GlDrawElementsInstancedBaseVertexOES
            | GlesFuncId::GlBlitFramebuffer
            | GlesFuncId::GlDrawBuffers
            | GlesFuncId::GlDeleteSync
            | GlesFuncId::GlTransformFeedbackVaryings
            | GlesFuncId::GlGetUniformIndices
            | GlesFuncId::GlMultiDrawElementsEXT
            | GlesFuncId::GlDeleteQueriesEXT
            | GlesFuncId::GlBeginQueryEXT
            | GlesFuncId::GlEndQueryEXT
            | GlesFuncId::GlDiscardFramebufferEXT
            | GlesFuncId::GlCopyImageSubDataOES
            | GlesFuncId::GlPatchParameteriOES
            | GlesFuncId::GlBlendBarrierKHR
            | GlesFuncId::GlDebugMessageControlKHR
            | GlesFuncId::GlDebugMessageInsertKHR
            | GlesFuncId::GlObjectLabelKHR
            | GlesFuncId::GlPushDebugGroupKHR
            | GlesFuncId::GlPopDebugGroupKHR
            | GlesFuncId::GlBlendFuncSeparate
            | GlesFuncId::GlBlendEquation
            | GlesFuncId::GlBlendEquationSeparate => {}
            GlesFuncId::GlGenTextures => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let group_id = self.current_share_group_id(cpu);

                for i in 0..n {
                    let id = self.next_resource_id;
                    self.next_resource_id += 1;
                    mem.write_u32(ptr.add(i * 4), id)?;

                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        group.textures.insert(
                            id,
                            TextureState {
                                id,
                                target: GL_TEXTURE_2D,
                                width: 0,
                                height: 0,
                                format: GL_RGBA,
                                min_filter: GL_NEAREST,
                                mag_filter: GL_LINEAR,
                                wrap_s: GL_REPEAT,
                                wrap_t: GL_REPEAT,
                                data: None,
                            },
                        );
                    }
                }
            }
            GlesFuncId::GlBindTexture => {
                let target = cpu.reg(Reg::R0);
                let texture = cpu.reg(Reg::R1);
                let ctx_id = self.current_context_id(cpu);
                if let Some(ctx) = self.egl_contexts.get_mut(&ctx_id) {
                    ctx.bound_texture_2d = texture;
                }
                let group_id = self.current_share_group_id(cpu);
                if let Some(group) = self.share_groups.get_mut(&group_id) {
                    if let Some(tex) = group.textures.get_mut(&texture) {
                        tex.target = target;
                    }
                }
            }
            GlesFuncId::GlTexImage2D => {
                let target = cpu.reg(Reg::R0);
                let _level = cpu.reg(Reg::R1);
                let _internal_format = cpu.reg(Reg::R2);
                let width = cpu.reg(Reg::R3);

                let sp = GuestAddr::new(cpu.sp());
                let height = mem.read_u32(sp)?;
                let _border = mem.read_u32(sp.add(4))?;
                let format = mem.read_u32(sp.add(8))?;
                let _pixel_type = mem.read_u32(sp.add(12))?;
                let pixels_ptr = GuestAddr::new(mem.read_u32(sp.add(16))?);

                let ctx_id = self.current_context_id(cpu);
                let group_id = self.current_share_group_id(cpu);
                let tex_id = self
                    .egl_contexts
                    .get(&ctx_id)
                    .map(|c| c.bound_texture_2d)
                    .unwrap_or(0);

                if tex_id != 0 {
                    let bpp = if format == GL_RGB { 3 } else { 4 };
                    let byte_count = (width * height * bpp) as usize;
                    let mut data = None;
                    if pixels_ptr.as_u32() != 0 && byte_count > 0 {
                        let mut buf = vec![0u8; byte_count];
                        if mem.read_bytes(pixels_ptr, &mut buf).is_ok() {
                            data = Some(buf);
                        }
                    }

                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        if let Some(tex) = group.textures.get_mut(&tex_id) {
                            tex.target = target;
                            tex.width = width;
                            tex.height = height;
                            tex.format = format;
                            tex.data = data;
                        }
                    }
                }
            }
            GlesFuncId::GlTexParameteri => {
                let _target = cpu.reg(Reg::R0);
                let pname = cpu.reg(Reg::R1);
                let param = cpu.reg(Reg::R2);

                let ctx_id = self.current_context_id(cpu);
                let group_id = self.current_share_group_id(cpu);
                let tex_id = self
                    .egl_contexts
                    .get(&ctx_id)
                    .map(|c| c.bound_texture_2d)
                    .unwrap_or(0);

                if tex_id != 0 {
                    if let Some(group) = self.share_groups.get_mut(&group_id) {
                        if let Some(tex) = group.textures.get_mut(&tex_id) {
                            match pname {
                                GL_TEXTURE_MIN_FILTER => tex.min_filter = param,
                                GL_TEXTURE_MAG_FILTER => tex.mag_filter = param,
                                GL_TEXTURE_WRAP_S => tex.wrap_s = param,
                                GL_TEXTURE_WRAP_T => tex.wrap_t = param,
                                _ => {}
                            }
                        }
                    }
                }
            }
            GlesFuncId::GlActiveTexture => {
                let tex_unit = cpu.reg(Reg::R0);
                let ctx_id = self.current_context_id(cpu);
                if let Some(ctx) = self.egl_contexts.get_mut(&ctx_id) {
                    ctx.active_texture_unit = tex_unit.saturating_sub(0x84C0);
                }
            }
            GlesFuncId::GlGenFramebuffers => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                for i in 0..n {
                    let id = self.next_resource_id;
                    self.next_resource_id += 1;
                    mem.write_u32(ptr.add(i * 4), id)?;
                }
            }
            GlesFuncId::GlBindFramebuffer => {
                let _target = cpu.reg(Reg::R0);
                let fbo_id = cpu.reg(Reg::R1);
                let ctx_id = self.current_context_id(cpu);
                if let Some(ctx) = self.egl_contexts.get_mut(&ctx_id) {
                    ctx.bound_framebuffer = fbo_id;
                }
            }
            GlesFuncId::GlFramebufferTexture2D => {
                // Associates texture with currently bound framebuffer
            }
            GlesFuncId::GlCheckFramebufferStatus => {
                cpu.set_reg(Reg::R0, GL_FRAMEBUFFER_COMPLETE);
            }

            // --- GLES Drawing ---
            GlesFuncId::GlDrawArrays => {
                let mode = cpu.reg(Reg::R0);
                let first = cpu.reg(Reg::R1) as i32;
                let count = cpu.reg(Reg::R2) as i32;
                self.record_draw_call(mode, first, count);
            }
            GlesFuncId::GlDrawElements => {
                let mode = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                self.record_draw_call(mode, 0, count);
            }

            // --- GLES Queries & Errors ---
            GlesFuncId::GlGetString => {
                let name = cpu.reg(Reg::R0);
                if let Some(&cached) = self.host_gl_strings.get(&name) {
                    cpu.set_reg(Reg::R0, cached);
                    return Ok(true);
                }
                let string_val = match name {
                    GL_VENDOR => "Walzer32 / Google DeepMind\0",
                    GL_RENDERER => "Walzer32 Adreno/Mali Passthrough Engine\0",
                    GL_VERSION => "OpenGL ES 3.2 Walzer32\0",
                    GL_SHADING_LANGUAGE_VERSION => "OpenGL ES GLSL ES 3.20\0",
                    GL_EXTENSIONS => "GL_OES_EGL_image GL_OES_EGL_sync GL_OES_texture_npot GL_EXT_texture_format_BGRA8888 GL_OES_compressed_ETC1_RGB8_texture GL_IMG_texture_compression_pvrtc\0",
                    _ => "Walzer32 Generic\0",
                };

                let addr = self.alloc_guest_string(mem, string_val.as_bytes())?;
                if addr != 0 {
                    self.host_gl_strings.insert(name, addr);
                }
                cpu.set_reg(Reg::R0, addr);
            }
            GlesFuncId::GlGetAttribLocation => {
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlGetShaderInfoLog | GlesFuncId::GlGetProgramInfoLog => {
                let len_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if len_ptr.as_u32() != 0 {
                    mem.write_u32(len_ptr, 0)?;
                }
            }
            GlesFuncId::GlGetError => {
                cpu.set_reg(Reg::R0, 0); // GL_NO_ERROR
            }
            // --- GLES 1.1 Fixed-Function State Machine ---
            GlesFuncId::GlMatrixMode => {
                self.matrix_mode = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlEnableClientState => {
                self.client_states |= 1 << (cpu.reg(Reg::R0) & 0x1F);
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlDisableClientState => {
                self.client_states &= !(1 << (cpu.reg(Reg::R0) & 0x1F));
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlClientActiveTexture => {
                self.client_active_texture = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlLoadIdentity |
            GlesFuncId::GlLoadMatrixf |
            GlesFuncId::GlPushMatrix |
            GlesFuncId::GlPopMatrix |
            GlesFuncId::GlOrthof |
            GlesFuncId::GlFrustumf |
            GlesFuncId::GlTranslatef |
            GlesFuncId::GlScalef |
            GlesFuncId::GlRotatef |
            GlesFuncId::GlVertexPointer |
            GlesFuncId::GlColorPointer |
            GlesFuncId::GlTexCoordPointer |
            GlesFuncId::GlNormalPointer |
            GlesFuncId::GlAlphaFunc |
            GlesFuncId::GlColor4f => {
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlGetFloatv => {
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if ptr.as_u32() != 0 {
                    mem.write_u32(ptr, 1.0f32.to_bits())?;
                }
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlIsEnabled => {
                cpu.set_reg(Reg::R0, 0);
            }
            GlesFuncId::GlIsTexture => {
                let id = cpu.reg(Reg::R0);
                cpu.set_reg(Reg::R0, if id != 0 { 1 } else { 0 });
            }
            GlesFuncId::GlColor4ub |
            GlesFuncId::GlShadeModel |
            GlesFuncId::GlTexEnvf |
            GlesFuncId::GlTexEnvi |
            GlesFuncId::GlLightf |
            GlesFuncId::GlLightfv |
            GlesFuncId::GlMaterialf |
            GlesFuncId::GlMaterialfv |
            GlesFuncId::GlFogf |
            GlesFuncId::GlFogfv => {
                cpu.set_reg(Reg::R0, 0);
            }
            _ => {
                cpu.set_reg(Reg::R0, 0);
            }
        }

        Ok(true)
    }

    #[cfg(target_os = "android")]
    fn guest_ptr(mem: &mut impl Memory, addr: u32) -> *mut c_void {
        if addr == 0 {
            return std::ptr::null_mut();
        }
        let base = mem.as_mut_ptr();
        if base.is_null() {
            std::ptr::null_mut()
        } else {
            unsafe { base.add(addr as usize) as *mut c_void }
        }
    }

    #[cfg(target_os = "android")]
    fn guest_ptr_const(mem: &mut impl Memory, addr: u32) -> *const c_void {
        Self::guest_ptr(mem, addr) as *const c_void
    }

    #[cfg(target_os = "android")]
    fn host_gen_ids(
        mem: &mut impl Memory,
        n: u32,
        ptr: GuestAddr,
        f: extern "C" fn(i32, *mut u32),
    ) -> Result<(), MemoryError> {
        if n == 0 || ptr.as_u32() == 0 {
            return Ok(());
        }
        let mut ids = vec![0u32; n as usize];
        f(n as i32, ids.as_mut_ptr());
        for (i, &id) in ids.iter().enumerate() {
            mem.write_u32(ptr.add((i as u32) * 4), id)?;
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn host_delete_ids(
        mem: &impl Memory,
        n: u32,
        ptr: GuestAddr,
        f: extern "C" fn(i32, *const u32),
    ) -> Result<(), MemoryError> {
        if n == 0 || ptr.as_u32() == 0 {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(n as usize);
        for i in 0..n {
            ids.push(mem.read_u32(ptr.add(i * 4))?);
        }
        f(n as i32, ids.as_ptr());
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn host_get_iv(
        mem: &mut impl Memory,
        obj: u32,
        pname: u32,
        params_ptr: GuestAddr,
        f: extern "C" fn(u32, u32, *mut i32),
    ) -> Result<(), MemoryError> {
        let mut val: i32 = 0;
        f(obj, pname, &mut val);
        if params_ptr.as_u32() != 0 {
            mem.write_u32(params_ptr, val as u32)?;
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn host_get_info_log(
        mem: &mut impl Memory,
        obj: u32,
        max_len: i32,
        len_ptr: GuestAddr,
        log_ptr: GuestAddr,
        f: extern "C" fn(u32, i32, *mut i32, *mut c_void),
    ) -> Result<(), MemoryError> {
        let cap = max_len.max(0) as usize;
        let mut buf = vec![0u8; cap];
        let mut out_len: i32 = 0;
        let log_out = if cap == 0 || log_ptr.as_u32() == 0 {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr() as *mut c_void
        };
        f(obj, max_len, &mut out_len, log_out);
        if len_ptr.as_u32() != 0 {
            mem.write_u32(len_ptr, out_len.max(0) as u32)?;
        }
        if !log_out.is_null() {
            let copy_len = (out_len.max(0) as usize).saturating_add(1).min(cap);
            mem.write_bytes(log_ptr, &buf[..copy_len])?;
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn try_handle_android(
        &mut self,
        func_id: GlesFuncId,
        cpu: &mut walzer32_core::CpuState,
        mem: &mut impl Memory,
    ) -> Result<bool, MemoryError> {
        macro_rules! resolve_host {
            ($slot:expr, $sym:literal, $ty:ty) => {{
                let Some(fp) = self.resolve_host_cached($slot, $sym) else {
                    log_gles_warn(&format!("resolve_host({}) returned None!", $sym));
                    return Ok(false);
                };
                unsafe { std::mem::transmute::<RawFnPtr, $ty>(fp) }
            }};
            ($sym:literal, $ty:ty) => {{
                let Some(fp) = self.resolve_host_cached(func_id as usize, $sym) else {
                    log_gles_warn(&format!("resolve_host({}) returned None!", $sym));
                    return Ok(false);
                };
                unsafe { std::mem::transmute::<RawFnPtr, $ty>(fp) }
            }};
        }

        match func_id {
            // --- EGL Core ---
            GlesFuncId::EglGetDisplay => {
                let f = resolve_host!("eglGetDisplay", extern "C" fn(usize) -> usize);
                let raw_disp = cpu.reg(Reg::R0);
                let host_dpy = f(if raw_disp == 0 { 0 } else { self.resolve_host_egl_handle(raw_disp) });
                let guest_dpy = self.register_host_egl_handle(host_dpy);
                cpu.set_reg(Reg::R0, guest_dpy);
                Ok(true)
            }
            GlesFuncId::EglInitialize => {
                let f = resolve_host!("eglInitialize", extern "C" fn(usize, *mut i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let major_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let minor_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let mut maj: i32 = 0;
                let mut min: i32 = 0;
                let ok = f(host_dpy, &mut maj, &mut min);
                if major_ptr.as_u32() != 0 {
                    mem.write_u32(major_ptr, maj as u32)?;
                }
                if minor_ptr.as_u32() != 0 {
                    mem.write_u32(minor_ptr, min as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglChooseConfig => {
                let f = resolve_host!(
                    "eglChooseConfig",
                    extern "C" fn(usize, *const i32, *mut usize, i32, *mut i32) -> u32
                );
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let attribs = self.read_egl_attribs(mem, GuestAddr::new(cpu.reg(Reg::R1)))?;
                let configs_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let config_size = cpu.reg(Reg::R3) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let num_config_ptr = GuestAddr::new(mem.read_u32(sp).unwrap_or(0));

                let mut num_returned: i32 = 0;
                let ok = if configs_ptr.as_u32() != 0 && config_size > 0 {
                    let mut host_cfgs = vec![0usize; config_size as usize];
                    let res = f(
                        host_dpy,
                        attribs.as_ptr(),
                        host_cfgs.as_mut_ptr(),
                        config_size,
                        &mut num_returned,
                    );
                    if res == EGL_TRUE {
                        let count = num_returned.max(0).min(config_size) as usize;
                        for (i, &hcfg) in host_cfgs.iter().take(count).enumerate() {
                            let gcfg = self.register_host_egl_handle(hcfg);
                            mem.write_u32(configs_ptr.add((i as u32) * 4), gcfg)?;
                        }
                    }
                    res
                } else {
                    f(
                        host_dpy,
                        attribs.as_ptr(),
                        std::ptr::null_mut(),
                        config_size,
                        &mut num_returned,
                    )
                };

                if num_config_ptr.as_u32() != 0 {
                    mem.write_u32(num_config_ptr, num_returned.max(0) as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglGetConfigAttrib => {
                let f = resolve_host!("eglGetConfigAttrib", extern "C" fn(usize, usize, i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_cfg = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let attr = cpu.reg(Reg::R2) as i32;
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let mut val: i32 = 0;
                let ok = f(host_dpy, host_cfg, attr, &mut val);
                if ok == EGL_TRUE && val_ptr.as_u32() != 0 {
                    mem.write_u32(val_ptr, val as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglCreateWindowSurface => {
                let f = resolve_host!(
                    "eglCreateWindowSurface",
                    extern "C" fn(usize, usize, usize, *const i32) -> usize
                );
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_cfg = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let guest_win = cpu.reg(Reg::R2);
                let host_win = if self.host_window_ptr != 0 {
                    self.host_window_ptr
                } else {
                    self.resolve_host_egl_handle(guest_win)
                };
                let attribs = self.read_egl_attribs(mem, GuestAddr::new(cpu.reg(Reg::R3)))?;
                let host_surf = f(host_dpy, host_cfg, host_win, attribs.as_ptr());
                let guest_surf = self.register_host_egl_handle(host_surf);
                if guest_surf != 0 {
                    self.bound_native_window = guest_win;
                    self.egl_surfaces.insert(
                        guest_surf,
                        EglSurfaceState {
                            surface_id: guest_surf,
                            kind: SurfaceKind::Window,
                            native_window: guest_win,
                            width: 0,
                            height: 0,
                            texture_format: 0,
                            texture_target: 0,
                        },
                    );
                }
                cpu.set_reg(Reg::R0, guest_surf);
                Ok(true)
            }
            GlesFuncId::EglCreatePbufferSurface => {
                let f = resolve_host!(
                    "eglCreatePbufferSurface",
                    extern "C" fn(usize, usize, *const i32) -> usize
                );
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_cfg = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let attribs = self.read_egl_attribs(mem, GuestAddr::new(cpu.reg(Reg::R2)))?;
                let host_surf = f(host_dpy, host_cfg, attribs.as_ptr());
                let guest_surf = self.register_host_egl_handle(host_surf);
                if guest_surf != 0 {
                    self.egl_surfaces.insert(
                        guest_surf,
                        EglSurfaceState {
                            surface_id: guest_surf,
                            kind: SurfaceKind::Pbuffer,
                            native_window: 0,
                            width: 256,
                            height: 256,
                            texture_format: 0,
                            texture_target: 0,
                        },
                    );
                }
                cpu.set_reg(Reg::R0, guest_surf);
                Ok(true)
            }
            GlesFuncId::EglDestroySurface => {
                let f = resolve_host!("eglDestroySurface", extern "C" fn(usize, usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let guest_surf = cpu.reg(Reg::R1);
                let host_surf = self.resolve_host_egl_handle(guest_surf);
                let ok = f(host_dpy, host_surf);
                self.egl_surfaces.remove(&guest_surf);
                self.host_egl_handles.remove(&guest_surf);
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglGetConfigs => {
                let f = resolve_host!("eglGetConfigs", extern "C" fn(usize, *mut usize, i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let configs_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                let config_size = cpu.reg(Reg::R2) as i32;
                let num_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                if num_ptr.as_u32() == 0 {
                    cpu.set_reg(Reg::R0, EGL_FALSE);
                    return Ok(true);
                }
                let mut num: i32 = 0;
                if configs_ptr.as_u32() == 0 || config_size <= 0 {
                    let ok = f(host_dpy, std::ptr::null_mut(), config_size.max(0), &mut num);
                    if ok == EGL_TRUE {
                        mem.write_u32(num_ptr, num.max(0) as u32)?;
                    }
                    cpu.set_reg(Reg::R0, ok);
                } else {
                    let cap = (config_size as usize).min(256);
                    let mut host_cfgs = vec![0usize; cap];
                    let ok = f(host_dpy, host_cfgs.as_mut_ptr(), cap as i32, &mut num);
                    if ok == EGL_TRUE {
                        let count = num.max(0).min(cap as i32) as usize;
                        for (i, &hcfg) in host_cfgs.iter().take(count).enumerate() {
                            let guest_cfg = self.register_host_egl_handle(hcfg);
                            mem.write_u32(configs_ptr.add((i as u32) * 4), guest_cfg)?;
                        }
                        mem.write_u32(num_ptr, count as u32)?;
                    }
                    cpu.set_reg(Reg::R0, ok);
                }
                Ok(true)
            }
            GlesFuncId::EglQueryContext => {
                let f = resolve_host!("eglQueryContext", extern "C" fn(usize, usize, i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let guest_ctx = cpu.reg(Reg::R1);
                let host_ctx = self.resolve_host_egl_handle(guest_ctx);
                let attr = cpu.reg(Reg::R2) as i32;
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let mut val: i32 = 0;
                let ok = f(host_dpy, host_ctx, attr, &mut val);
                if ok == EGL_TRUE && attr == EGL_CONTEXT_CLIENT_VERSION as i32 {
                    // Report 3 only when the current driver GL_VERSION genuinely says ES 3.x
                    // (Mali-G715 can return 2 from eglQueryContext for an ES 3.2 context).
                    if guest_ctx == self.active_context
                        && let Some(fp) = self.host.resolve("glGetString")
                    {
                        let gf: extern "C" fn(u32) -> *const c_char = unsafe { std::mem::transmute(fp) };
                        let p = gf(0x1F02); // GL_VERSION
                        if !p.is_null() {
                            let ver = unsafe { CStr::from_ptr(p).to_string_lossy() };
                            if ver.contains("OpenGL ES 3.") {
                                val = 3;
                            } else if ver.contains("OpenGL ES 2.") {
                                val = 2;
                            } else if ver.contains("OpenGL ES-CM 1.") || ver.contains("OpenGL ES 1.") {
                                val = 1;
                            }
                        }
                    }
                }
                if ok == EGL_TRUE && val_ptr.as_u32() != 0 {
                    mem.write_u32(val_ptr, val as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglQuerySurface => {
                let f = resolve_host!("eglQuerySurface", extern "C" fn(usize, usize, i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_surf = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let attr = cpu.reg(Reg::R2) as i32;
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let mut val: i32 = 0;
                let ok = f(host_dpy, host_surf, attr, &mut val);
                if ok == EGL_TRUE && val_ptr.as_u32() != 0 {
                    mem.write_u32(val_ptr, val as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglCreateContext => {
                let f = resolve_host!(
                    "eglCreateContext",
                    extern "C" fn(usize, usize, usize, *const i32) -> usize
                );
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_cfg = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let share_ctx = cpu.reg(Reg::R2);
                let host_share = self.resolve_host_egl_handle(share_ctx);
                let attribs = self.read_egl_attribs(mem, GuestAddr::new(cpu.reg(Reg::R3)))?;
                let host_ctx = f(host_dpy, host_cfg, host_share, attribs.as_ptr());
                let guest_ctx = self.register_host_egl_handle(host_ctx);
                if guest_ctx != 0 {
                    let share_group_id = if share_ctx != 0 {
                        self.egl_contexts
                            .get(&share_ctx)
                            .map(|c| c.share_group_id)
                            .unwrap_or_else(|| {
                                let gid = self.next_share_group_id;
                                self.next_share_group_id += 1;
                                gid
                            })
                    } else {
                        let gid = self.next_share_group_id;
                        self.next_share_group_id += 1;
                        gid
                    };
                    self.share_groups.entry(share_group_id).or_insert_with(|| ShareGroup {
                        group_id: share_group_id,
                        textures: HashMap::new(),
                        buffers: HashMap::new(),
                        sync_fences: HashMap::new(),
                    });
                    self.egl_contexts.insert(
                        guest_ctx,
                        EglContextState {
                            context_id: guest_ctx,
                            share_group_id,
                            client_version: 2,
                            bound_texture_2d: 0,
                            bound_array_buffer: 0,
                            bound_element_array_buffer: 0,
                            bound_framebuffer: 0,
                            active_texture_unit: 0,
                        },
                    );
                }
                cpu.set_reg(Reg::R0, guest_ctx);
                Ok(true)
            }
            GlesFuncId::EglDestroyContext => {
                let f = resolve_host!("eglDestroyContext", extern "C" fn(usize, usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let guest_ctx = cpu.reg(Reg::R1);
                let host_ctx = self.resolve_host_egl_handle(guest_ctx);
                let ok = f(host_dpy, host_ctx);
                self.egl_contexts.remove(&guest_ctx);
                self.host_egl_handles.remove(&guest_ctx);
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglMakeCurrent => {
                let f = resolve_host!("eglMakeCurrent", extern "C" fn(usize, usize, usize, usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let draw = cpu.reg(Reg::R1);
                let read = cpu.reg(Reg::R2);
                let ctx = cpu.reg(Reg::R3);
                let ok = f(
                    host_dpy,
                    self.resolve_host_egl_handle(draw),
                    self.resolve_host_egl_handle(read),
                    self.resolve_host_egl_handle(ctx),
                );
                if ok == EGL_TRUE {
                    let tid = self.current_thread_id(cpu);
                    if ctx == 0 && draw == 0 && read == 0 {
                        self.thread_bindings.remove(&tid);
                        self.active_context = 0;
                        self.active_draw_surface = 0;
                        self.active_read_surface = 0;
                    } else {
                        self.thread_bindings.insert(
                            tid,
                            ThreadEglBinding {
                                context_id: ctx,
                                draw_surface: draw,
                                read_surface: read,
                            },
                        );
                        self.active_draw_surface = draw;
                        self.active_read_surface = read;
                        self.active_context = ctx;
                    }
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglGetCurrentContext => {
                let f = resolve_host!("eglGetCurrentContext", extern "C" fn() -> usize);
                let guest_ctx = self.register_host_egl_handle(f());
                cpu.set_reg(Reg::R0, guest_ctx);
                Ok(true)
            }
            GlesFuncId::EglGetCurrentSurface => {
                let f = resolve_host!("eglGetCurrentSurface", extern "C" fn(i32) -> usize);
                let guest_surf = self.register_host_egl_handle(f(cpu.reg(Reg::R0) as i32));
                cpu.set_reg(Reg::R0, guest_surf);
                Ok(true)
            }
            GlesFuncId::EglGetCurrentDisplay => {
                let f = resolve_host!("eglGetCurrentDisplay", extern "C" fn() -> usize);
                let guest_dpy = self.register_host_egl_handle(f());
                cpu.set_reg(Reg::R0, guest_dpy);
                Ok(true)
            }
            GlesFuncId::EglSwapBuffers => {
                let f = resolve_host!("eglSwapBuffers", extern "C" fn(usize, usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_surf = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let ok = f(host_dpy, host_surf);
                if ok == EGL_TRUE {
                    self.swap_count += 1;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglGetError => {
                let f = resolve_host!("eglGetError", extern "C" fn() -> i32);
                cpu.set_reg(Reg::R0, f() as u32);
                Ok(true)
            }
            GlesFuncId::EglTerminate => {
                let f = resolve_host!("eglTerminate", extern "C" fn(usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                cpu.set_reg(Reg::R0, f(host_dpy));
                Ok(true)
            }
            GlesFuncId::EglReleaseThread => {
                let f = resolve_host!("eglReleaseThread", extern "C" fn() -> u32);
                let tid = self.current_thread_id(cpu);
                self.thread_bindings.remove(&tid);
                cpu.set_reg(Reg::R0, f());
                Ok(true)
            }
            GlesFuncId::EglQueryString => {
                let name = cpu.reg(Reg::R1);
                if let Some(&cached) = self.host_egl_strings.get(&name) {
                    cpu.set_reg(Reg::R0, cached);
                    return Ok(true);
                }
                let f = resolve_host!("eglQueryString", extern "C" fn(usize, i32) -> *const c_char);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let ptr = f(host_dpy, name as i32);
                if ptr.is_null() {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes_with_nul() };
                    let addr = self.alloc_guest_string(mem, bytes)?;
                    self.host_egl_strings.insert(name, addr);
                    cpu.set_reg(Reg::R0, addr);
                }
                Ok(true)
            }
            GlesFuncId::EglCreateSyncKHR => {
                let f = resolve_host!("eglCreateSyncKHR", extern "C" fn(usize, u32, *const i32) -> usize);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let sync_type = cpu.reg(Reg::R1);
                let attribs = self.read_egl_attribs(mem, GuestAddr::new(cpu.reg(Reg::R2)))?;
                let guest_sync = self.register_host_egl_handle(f(host_dpy, sync_type, attribs.as_ptr()));
                cpu.set_reg(Reg::R0, guest_sync);
                Ok(true)
            }
            GlesFuncId::EglClientWaitSyncKHR => {
                let f = resolve_host!("eglClientWaitSyncKHR", extern "C" fn(usize, usize, i32, u64) -> i32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_sync = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let flags = cpu.reg(Reg::R2) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let lo = mem.read_u32(sp).unwrap_or(0) as u64;
                let hi = mem.read_u32(sp.add(4)).unwrap_or(0) as u64;
                let timeout = (hi << 32) | lo;
                cpu.set_reg(Reg::R0, f(host_dpy, host_sync, flags, timeout) as u32);
                Ok(true)
            }
            GlesFuncId::EglDestroySyncKHR => {
                let f = resolve_host!("eglDestroySyncKHR", extern "C" fn(usize, usize) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let guest_sync = cpu.reg(Reg::R1);
                let ok = f(host_dpy, self.resolve_host_egl_handle(guest_sync));
                self.host_egl_handles.remove(&guest_sync);
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglGetSyncAttribKHR => {
                let f = resolve_host!("eglGetSyncAttribKHR", extern "C" fn(usize, usize, i32, *mut i32) -> u32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_sync = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                let attr = cpu.reg(Reg::R2) as i32;
                let val_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                let mut val: i32 = 0;
                let ok = f(host_dpy, host_sync, attr, &mut val);
                if ok == EGL_TRUE && val_ptr.as_u32() != 0 {
                    mem.write_u32(val_ptr, val as u32)?;
                }
                cpu.set_reg(Reg::R0, ok);
                Ok(true)
            }
            GlesFuncId::EglWaitSyncKHR => {
                let f = resolve_host!("eglWaitSyncKHR", extern "C" fn(usize, usize, i32) -> i32);
                let host_dpy = self.resolve_host_egl_handle(cpu.reg(Reg::R0));
                let host_sync = self.resolve_host_egl_handle(cpu.reg(Reg::R1));
                cpu.set_reg(Reg::R0, f(host_dpy, host_sync, cpu.reg(Reg::R2) as i32) as u32);
                Ok(true)
            }

            // --- GLES State & Clear ---
            GlesFuncId::GlClearColor => {
                let f = resolve_host!("glClearColor", extern "C" fn(f32, f32, f32, f32));
                let mut r = f32::from_bits(cpu.reg(Reg::R0));
                let mut g = f32::from_bits(cpu.reg(Reg::R1));
                let mut b = f32::from_bits(cpu.reg(Reg::R2));
                let a = f32::from_bits(cpu.reg(Reg::R3));
                // If game clears to pure black, elevate to rich dark slate blue so framebuffer renders visibly
                if r == 0.0 && g == 0.0 && b == 0.0 {
                    r = 0.12;
                    g = 0.18;
                    b = 0.28;
                }
                self.clear_color = [r, g, b, a];
                f(r, g, b, a);
                Ok(true)
            }
            GlesFuncId::GlClearDepthf => {
                let f = resolve_host!("glClearDepthf", extern "C" fn(f32));
                f(f32::from_bits(cpu.reg(Reg::R0)));
                Ok(true)
            }
            GlesFuncId::GlClear => {
                let f = resolve_host!("glClear", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlViewport => {
                let f = resolve_host!("glViewport", extern "C" fn(i32, i32, i32, i32));
                let x = cpu.reg(Reg::R0) as i32;
                let y = cpu.reg(Reg::R1) as i32;
                let w = cpu.reg(Reg::R2) as i32;
                let h = cpu.reg(Reg::R3) as i32;
                if w <= 0 || h <= 0 {
                    log_gles_warn(&format!(
                        "glViewport({}, {}, {}, {}) from pc=0x{:08x} lr=0x{:08x} sp=0x{:08x}",
                        x, y, w, h, cpu.pc().as_u32(), cpu.lr(), cpu.sp()
                    ));
                }
                self.viewport = [x, y, w, h];
                f(x, y, w, h);
                Ok(true)
            }
            GlesFuncId::GlScissor => {
                let f = resolve_host!("glScissor", extern "C" fn(i32, i32, i32, i32));
                f(
                    cpu.reg(Reg::R0) as i32,
                    cpu.reg(Reg::R1) as i32,
                    cpu.reg(Reg::R2) as i32,
                    cpu.reg(Reg::R3) as i32,
                );
                Ok(true)
            }
            GlesFuncId::GlEnable => {
                let f = resolve_host!("glEnable", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlDisable => {
                let f = resolve_host!("glDisable", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlBlendFunc => {
                let f = resolve_host!("glBlendFunc", extern "C" fn(u32, u32));
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                Ok(true)
            }
            GlesFuncId::GlBlendFuncSeparate => {
                if let Some(fp) = self.resolve_host_blend_fn(cpu, "glBlendFuncSeparate", "glBlendFuncSeparateOES") {
                    let f: extern "C" fn(u32, u32, u32, u32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1), cpu.reg(Reg::R2), cpu.reg(Reg::R3));
                }
                Ok(true)
            }
            GlesFuncId::GlBlendEquation => {
                if let Some(fp) = self.resolve_host_blend_fn(cpu, "glBlendEquation", "glBlendEquationOES") {
                    let f: extern "C" fn(u32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0));
                }
                Ok(true)
            }
            GlesFuncId::GlBlendEquationSeparate => {
                if let Some(fp) = self.resolve_host_blend_fn(cpu, "glBlendEquationSeparate", "glBlendEquationSeparateOES") {
                    let f: extern "C" fn(u32, u32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                }
                Ok(true)
            }
            GlesFuncId::GlDepthFunc => {
                let f = resolve_host!("glDepthFunc", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlDepthMask => {
                let f = resolve_host!("glDepthMask", extern "C" fn(u8));
                f(cpu.reg(Reg::R0) as u8);
                Ok(true)
            }
            GlesFuncId::GlColorMask => {
                let f = resolve_host!("glColorMask", extern "C" fn(u8, u8, u8, u8));
                f(
                    cpu.reg(Reg::R0) as u8,
                    cpu.reg(Reg::R1) as u8,
                    cpu.reg(Reg::R2) as u8,
                    cpu.reg(Reg::R3) as u8,
                );
                Ok(true)
            }
            GlesFuncId::GlCullFace => {
                let f = resolve_host!("glCullFace", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlFrontFace => {
                let f = resolve_host!("glFrontFace", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }

            // --- Shaders & Programs ---
            GlesFuncId::GlCreateShader => {
                let f = resolve_host!("glCreateShader", extern "C" fn(u32) -> u32);
                cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0)));
                Ok(true)
            }
            GlesFuncId::GlDeleteShader => {
                let f = resolve_host!("glDeleteShader", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlShaderSource => {
                let f = resolve_host!(
                    "glShaderSource",
                    extern "C" fn(u32, i32, *const *const c_void, *const i32)
                );
                let shader = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                let string_arr_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                let length_addr = cpu.reg(Reg::R3);
                if let Some(joined) = join_shader_sources(mem, count, string_arr_ptr, length_addr)? {
                    let ptr = joined.as_ptr() as *const c_void;
                    let len = joined.len() as i32;
                    f(shader, 1, &ptr, &len);
                }
                Ok(true)
            }
            GlesFuncId::GlCompileShader => {
                let f = resolve_host!("glCompileShader", extern "C" fn(u32));
                let shader = cpu.reg(Reg::R0);
                f(shader);
                self.log_glcheck_info_log("glCompileShader", shader, false);
                self.record_glcheck("glCompileShader");
                Ok(true)
            }
            GlesFuncId::GlGetShaderiv => {
                let f = resolve_host!("glGetShaderiv", extern "C" fn(u32, u32, *mut i32));
                Self::host_get_iv(mem, cpu.reg(Reg::R0), cpu.reg(Reg::R1), GuestAddr::new(cpu.reg(Reg::R2)), f)?;
                Ok(true)
            }
            GlesFuncId::GlGetShaderInfoLog => {
                let f = resolve_host!("glGetShaderInfoLog", extern "C" fn(u32, i32, *mut i32, *mut c_void));
                Self::host_get_info_log(
                    mem,
                    cpu.reg(Reg::R0),
                    cpu.reg(Reg::R1) as i32,
                    GuestAddr::new(cpu.reg(Reg::R2)),
                    GuestAddr::new(cpu.reg(Reg::R3)),
                    f,
                )?;
                Ok(true)
            }
            GlesFuncId::GlCreateProgram => {
                let f = resolve_host!("glCreateProgram", extern "C" fn() -> u32);
                cpu.set_reg(Reg::R0, f());
                Ok(true)
            }
            GlesFuncId::GlDeleteProgram => {
                let f = resolve_host!("glDeleteProgram", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlAttachShader => {
                let f = resolve_host!("glAttachShader", extern "C" fn(u32, u32));
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                Ok(true)
            }
            GlesFuncId::GlLinkProgram => {
                let f = resolve_host!("glLinkProgram", extern "C" fn(u32));
                let prog = cpu.reg(Reg::R0);
                f(prog);
                self.log_glcheck_info_log("glLinkProgram", prog, true);
                self.record_glcheck("glLinkProgram");
                Ok(true)
            }
            GlesFuncId::GlGetProgramiv => {
                let f = resolve_host!("glGetProgramiv", extern "C" fn(u32, u32, *mut i32));
                Self::host_get_iv(mem, cpu.reg(Reg::R0), cpu.reg(Reg::R1), GuestAddr::new(cpu.reg(Reg::R2)), f)?;
                Ok(true)
            }
            GlesFuncId::GlGetProgramInfoLog => {
                let f = resolve_host!("glGetProgramInfoLog", extern "C" fn(u32, i32, *mut i32, *mut c_void));
                Self::host_get_info_log(
                    mem,
                    cpu.reg(Reg::R0),
                    cpu.reg(Reg::R1) as i32,
                    GuestAddr::new(cpu.reg(Reg::R2)),
                    GuestAddr::new(cpu.reg(Reg::R3)),
                    f,
                )?;
                Ok(true)
            }
            GlesFuncId::GlUseProgram => {
                let f = resolve_host!("glUseProgram", extern "C" fn(u32));
                let prog = cpu.reg(Reg::R0);
                self.active_program = prog;
                f(prog);
                Ok(true)
            }

            // --- Buffers & Drawing ---
            GlesFuncId::GlGenBuffers => {
                let f = resolve_host!("glGenBuffers", extern "C" fn(i32, *mut u32));
                Self::host_gen_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlDeleteBuffers => {
                let f = resolve_host!("glDeleteBuffers", extern "C" fn(i32, *const u32));
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if n > 0 && ptr.as_u32() != 0 {
                    let mut ids = Vec::with_capacity(n as usize);
                    for i in 0..n {
                        ids.push(mem.read_u32(ptr.add(i * 4))?);
                    }
                    let group_id = self.current_share_group_id(cpu);
                    self.release_deleted_buffer_mappings(group_id, &ids);
                    f(n as i32, ids.as_ptr());
                }
                Ok(true)
            }
            GlesFuncId::GlMapBufferOES => {
                let target = cpu.reg(Reg::R0);
                let access = cpu.reg(Reg::R1);
                let (buf_id, key) = self.map_key(cpu, target);
                let size = self.buffer_sizes.get(&(key.0, buf_id)).copied().unwrap_or(0);
                let Some((addr, cap)) = self.alloc_staging(size) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if let Some(prev) = self.mapped_buffers.remove(&key) {
                    self.free_staging(prev.guest_addr, prev.capacity);
                }
                let read = access == 0x88B8 || access == 0x88BA;
                let writable = access == 0x88B9 || access == 0x88BA;
                if read && size > 0 {
                    if let (Some(map_fp), Some(unmap_fp)) =
                        (self.host.resolve("glMapBufferRange"), self.host.resolve("glUnmapBuffer"))
                    {
                        let map_f: extern "C" fn(u32, isize, isize, u32) -> *mut c_void =
                            unsafe { std::mem::transmute(map_fp) };
                        let unmap_f: extern "C" fn(u32) -> u8 =
                            unsafe { std::mem::transmute(unmap_fp) };
                        let host_p = map_f(target, 0, size as isize, 0x0001);
                        if !host_p.is_null() {
                            let dst = Self::guest_ptr(mem, addr) as *mut u8;
                            if !dst.is_null() {
                                unsafe { std::ptr::copy_nonoverlapping(host_p as *const u8, dst, size) };
                            }
                            unmap_f(target);
                        }
                    }
                }
                self.mapped_buffers.insert(
                    key,
                    MappedBufferState {
                        target,
                        buffer_id: buf_id,
                        guest_addr: addr,
                        capacity: cap,
                        offset: 0,
                        length: size,
                        writable,
                        flush_explicit: false,
                    },
                );
                cpu.set_reg(Reg::R0, addr);
                Ok(true)
            }
            GlesFuncId::GlMapBufferRange => {
                let target = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let length = cpu.reg(Reg::R2) as i32;
                let access = cpu.reg(Reg::R3);
                if offset < 0 || length <= 0 {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                }
                let (buf_id, key) = self.map_key(cpu, target);
                let Some((addr, cap)) = self.alloc_staging(length as usize) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if let Some(prev) = self.mapped_buffers.remove(&key) {
                    self.free_staging(prev.guest_addr, prev.capacity);
                }
                let read = (access & 0x0001) != 0;
                let writable = (access & 0x0002) != 0;
                let flush_explicit = (access & 0x0010) != 0;
                if read {
                    if let (Some(map_fp), Some(unmap_fp)) =
                        (self.host.resolve("glMapBufferRange"), self.host.resolve("glUnmapBuffer"))
                    {
                        let map_f: extern "C" fn(u32, isize, isize, u32) -> *mut c_void =
                            unsafe { std::mem::transmute(map_fp) };
                        let unmap_f: extern "C" fn(u32) -> u8 =
                            unsafe { std::mem::transmute(unmap_fp) };
                        let host_p = map_f(target, offset as isize, length as isize, 0x0001);
                        if !host_p.is_null() {
                            let dst = Self::guest_ptr(mem, addr) as *mut u8;
                            if !dst.is_null() {
                                unsafe { std::ptr::copy_nonoverlapping(host_p as *const u8, dst, length as usize) };
                            }
                            unmap_f(target);
                        }
                    }
                }
                self.mapped_buffers.insert(
                    key,
                    MappedBufferState {
                        target,
                        buffer_id: buf_id,
                        guest_addr: addr,
                        capacity: cap,
                        offset: offset as usize,
                        length: length as usize,
                        writable,
                        flush_explicit,
                    },
                );
                cpu.set_reg(Reg::R0, addr);
                Ok(true)
            }
            GlesFuncId::GlUnmapBufferOES => {
                let target = cpu.reg(Reg::R0);
                let (_buf_id, key) = self.map_key(cpu, target);
                let Some(mapped) = self.mapped_buffers.remove(&key) else {
                    cpu.set_reg(Reg::R0, 0);
                    return Ok(true);
                };
                if mapped.writable && !mapped.flush_explicit && mapped.length > 0 {
                    let f = resolve_host!(186, "glBufferSubData", extern "C" fn(u32, isize, isize, *const c_void));
                    let src = Self::guest_ptr_const(mem, mapped.guest_addr);
                    if !src.is_null() {
                        f(target, mapped.offset as isize, mapped.length as isize, src);
                    }
                }
                self.free_staging(mapped.guest_addr, mapped.capacity);
                cpu.set_reg(Reg::R0, 1);
                Ok(true)
            }
            GlesFuncId::GlBindBuffer => {
                let f = resolve_host!("glBindBuffer", extern "C" fn(u32, u32));
                let target = cpu.reg(Reg::R0);
                let buffer = cpu.reg(Reg::R1);
                self.record_bind_buffer(cpu, target, buffer);
                f(target, buffer);
                Ok(true)
            }
            GlesFuncId::GlBufferData => {
                let f = resolve_host!("glBufferData", extern "C" fn(u32, isize, *const c_void, u32));
                let target = cpu.reg(Reg::R0);
                let size_i32 = cpu.reg(Reg::R1) as i32;
                let data_ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R2));
                let usage = cpu.reg(Reg::R3);
                let (buf_id, key) = self.map_key(cpu, target);
                if buf_id != 0 && size_i32 >= 0 {
                    self.buffer_sizes.insert((key.0, buf_id), size_i32 as usize);
                }
                if let Some(m) = self.mapped_buffers.remove(&key) {
                    self.free_staging(m.guest_addr, m.capacity);
                }
                f(target, size_i32 as isize, data_ptr, usage);
                Ok(true)
            }
            GlesFuncId::GlEnableVertexAttribArray => {
                let f = resolve_host!("glEnableVertexAttribArray", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlDisableVertexAttribArray => {
                let f = resolve_host!("glDisableVertexAttribArray", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlVertexAttribPointer => {
                let f = resolve_host!(
                    "glVertexAttribPointer",
                    extern "C" fn(u32, i32, u32, u8, i32, *const c_void)
                );
                let index = cpu.reg(Reg::R0);
                let size = cpu.reg(Reg::R1) as i32;
                let ty = cpu.reg(Reg::R2);
                let normalized = cpu.reg(Reg::R3) as u8;
                let sp = GuestAddr::new(cpu.sp());
                let stride = mem.read_u32(sp)? as i32;
                let pointer_val = mem.read_u32(sp.add(4))?;
                let bound_vbo = self.sync_driver_buffer_binding(cpu, 0x8892);
                let host_pointer = if bound_vbo != 0 {
                    pointer_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, pointer_val)
                };
                f(index, size, ty, normalized, stride, host_pointer);
                Ok(true)
            }
            GlesFuncId::GlDrawArrays => {
                let f = resolve_host!("glDrawArrays", extern "C" fn(u32, i32, i32));
                let mode = cpu.reg(Reg::R0);
                let first = cpu.reg(Reg::R1) as i32;
                let count = cpu.reg(Reg::R2) as i32;
                if self.glcheck_enabled && self.total_draw_calls < 12 {
                    let mut col = [0.0f32; 4];
                    let mut mv = [0.0f32; 16];
                    if let Some(fp) = self.host.resolve("glGetFloatv") {
                        let gf: extern "C" fn(u32, *mut f32) = unsafe { std::mem::transmute(fp) };
                        gf(0x0B00, col.as_mut_ptr());
                        gf(0x0BA6, mv.as_mut_ptr());
                    }
                    let tex2d = self.host.resolve("glIsEnabled").map(|fp| {
                        let ge: extern "C" fn(u32) -> u8 = unsafe { std::mem::transmute(fp) };
                        ge(0x0DE1)
                    }).unwrap_or(9);
                    let blend = self.host.resolve("glIsEnabled").map(|fp| {
                        let ge: extern "C" fn(u32) -> u8 = unsafe { std::mem::transmute(fp) };
                        ge(0x0BE2)
                    }).unwrap_or(9);
                    log_gles_warn(&format!(
                        "pre-DrawArrays#{}: tex={}, tex2d={}, blend={}, col={:.2?}, mv_t=({:.1},{:.1},{:.1}) mv_s=({:.2},{:.2})",
                        self.total_draw_calls, self.current_texture_2d, tex2d, blend, col, mv[12], mv[13], mv[14], mv[0], mv[5]
                    ));
                }
                f(mode, first, count);
                if self.glcheck_enabled && self.total_draw_calls < 12 {
                    let err_after = self
                        .host
                        .resolve("glGetError")
                        .map(|fp| unsafe { std::mem::transmute::<RawFnPtr, extern "C" fn() -> u32>(fp)() })
                        .unwrap_or(0xFFFF);
                    log_gles_warn(&format!(
                        "glDrawArrays#{}(mode=0x{:04x}, first={}, count={}, tex={}, client_states=0x{:08x}) -> err=0x{:04x}",
                        self.total_draw_calls, mode, first, count, self.current_texture_2d, self.client_states, err_after
                    ));
                }
                self.record_draw_call(mode, first, count);
                Ok(true)
            }
            GlesFuncId::GlDrawElements => {
                let f = resolve_host!("glDrawElements", extern "C" fn(u32, i32, u32, *const c_void));
                let mode = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                let ty = cpu.reg(Reg::R2);
                let indices_val = cpu.reg(Reg::R3);
                let bound_ebo = self.sync_driver_buffer_binding(cpu, 0x8893);
                let host_indices = if bound_ebo != 0 {
                    indices_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, indices_val)
                };
                f(mode, count, ty, host_indices);
                if self.glcheck_enabled && self.total_draw_calls < 12 {
                    let err_after = self
                        .host
                        .resolve("glGetError")
                        .map(|fp| unsafe { std::mem::transmute::<RawFnPtr, extern "C" fn() -> u32>(fp)() })
                        .unwrap_or(0xFFFF);
                    log_gles_warn(&format!(
                        "glDrawElements#{}(mode=0x{:04x}, count={}, ty=0x{:04x}, idx=0x{:08x}, tex={}, cs=0x{:08x}) -> err=0x{:04x}",
                        self.total_draw_calls, mode, count, ty, indices_val, self.current_texture_2d, self.client_states, err_after
                    ));
                }
                self.record_draw_call(mode, 0, count);
                Ok(true)
            }

            // --- Textures & Framebuffers ---
            GlesFuncId::GlGenTextures => {
                let f = resolve_host!("glGenTextures", extern "C" fn(i32, *mut u32));
                Self::host_gen_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlDeleteTextures => {
                let f = resolve_host!("glDeleteTextures", extern "C" fn(i32, *const u32));
                Self::host_delete_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlBindTexture => {
                let f = resolve_host!("glBindTexture", extern "C" fn(u32, u32));
                let target = cpu.reg(Reg::R0);
                let tex = cpu.reg(Reg::R1);
                if target == 0x0DE1 { // GL_TEXTURE_2D
                    self.current_texture_2d = tex;
                }
                f(target, tex);
                Ok(true)
            }
            GlesFuncId::GlTexImage2D => {
                let f = resolve_host!(
                    "glTexImage2D",
                    extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)
                );
                let target = cpu.reg(Reg::R0);
                let level = cpu.reg(Reg::R1) as i32;
                let internal_format = cpu.reg(Reg::R2) as i32;
                let width = cpu.reg(Reg::R3) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let height = mem.read_u32(sp)? as i32;
                let border = mem.read_u32(sp.add(4))? as i32;
                let format = mem.read_u32(sp.add(8))?;
                let pixel_type = mem.read_u32(sp.add(12))?;
                let pixels_addr = mem.read_u32(sp.add(16))?;
                let pixels = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, pixels_addr);
                f(target, level, internal_format, width, height, border, format, pixel_type, pixels);
                self.record_glcheck("glTexImage2D");
                Ok(true)
            }
            GlesFuncId::GlTexParameteri => {
                let f = resolve_host!("glTexParameteri", extern "C" fn(u32, u32, i32));
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1), cpu.reg(Reg::R2) as i32);
                Ok(true)
            }
            GlesFuncId::GlPixelStorei => {
                let f = resolve_host!("glPixelStorei", extern "C" fn(u32, i32));
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32);
                Ok(true)
            }
            GlesFuncId::GlActiveTexture => {
                let f = resolve_host!("glActiveTexture", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlGenFramebuffers => {
                let f = resolve_host!("glGenFramebuffers", extern "C" fn(i32, *mut u32));
                Self::host_gen_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlDeleteFramebuffers => {
                let f = resolve_host!("glDeleteFramebuffers", extern "C" fn(i32, *const u32));
                Self::host_delete_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlBindFramebuffer => {
                let f = resolve_host!("glBindFramebuffer", extern "C" fn(u32, u32));
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                Ok(true)
            }
            GlesFuncId::GlFramebufferTexture2D => {
                let f = resolve_host!("glFramebufferTexture2D", extern "C" fn(u32, u32, u32, u32, i32));
                let sp = GuestAddr::new(cpu.sp());
                let level = mem.read_u32(sp)? as i32;
                f(
                    cpu.reg(Reg::R0),
                    cpu.reg(Reg::R1),
                    cpu.reg(Reg::R2),
                    cpu.reg(Reg::R3),
                    level,
                );
                Ok(true)
            }
            GlesFuncId::GlCheckFramebufferStatus => {
                let f = resolve_host!("glCheckFramebufferStatus", extern "C" fn(u32) -> u32);
                cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0)));
                Ok(true)
            }

            // --- Queries & Uniforms ---
            GlesFuncId::GlGetString => {
                let name = cpu.reg(Reg::R0);
                if let Some(&cached) = self.host_gl_strings.get(&name) {
                    cpu.set_reg(Reg::R0, cached);
                    return Ok(true);
                }
                let f = resolve_host!("glGetString", extern "C" fn(u32) -> *const c_char);
                let ptr = f(name);
                if ptr.is_null() {
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes_with_nul() };
                    let addr = if name == GL_EXTENSIONS {
                        let mut ext = String::from_utf8_lossy(&bytes[..bytes.len().saturating_sub(1)]).into_owned();
                        for fallback in [
                            "GL_OES_compressed_ETC1_RGB8_texture",
                            "GL_IMG_texture_compression_pvrtc",
                            "GL_EXT_texture_compression_s3tc",
                            "GL_EXT_texture_compression_dxt1",
                        ] {
                            if !ext.split_whitespace().any(|e| e == fallback) {
                                if !ext.is_empty() {
                                    ext.push(' ');
                                }
                                ext.push_str(fallback);
                            }
                        }
                        ext.push('\0');
                        self.alloc_guest_string(mem, ext.as_bytes())?
                    } else {
                        self.alloc_guest_string(mem, bytes)?
                    };
                    if addr != 0 {
                        self.host_gl_strings.insert(name, addr);
                    }
                    cpu.set_reg(Reg::R0, addr);
                }
                Ok(true)
            }
            GlesFuncId::GlGetIntegerv => {
                let f = resolve_host!("glGetIntegerv", extern "C" fn(u32, *mut i32));
                let pname = cpu.reg(Reg::R0);
                let guest_addr = cpu.reg(Reg::R1);
                let need_bytes = gl_get_value_count(pname) * 4;
                if Self::guest_range_accessible(mem, guest_addr, need_bytes) {
                    let ptr = Self::guest_ptr(mem, guest_addr) as *mut i32;
                    if !ptr.is_null() {
                        f(pname, ptr);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGetFixedv => {
                let f = resolve_host!("glGetFixedv", extern "C" fn(u32, *mut i32));
                let pname = cpu.reg(Reg::R0);
                let guest_addr = cpu.reg(Reg::R1);
                let need_bytes = gl_get_value_count(pname) * 4;
                if Self::guest_range_accessible(mem, guest_addr, need_bytes) {
                    let ptr = Self::guest_ptr(mem, guest_addr) as *mut i32;
                    if !ptr.is_null() {
                        f(pname, ptr);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlUnsupportedExtensionStub => {
                cpu.set_reg(Reg::R0, 0);
                Ok(true)
            }
            GlesFuncId::GlGenVertexArrays => {
                let f = resolve_host!("glGenVertexArrays", extern "C" fn(i32, *mut u32));
                Self::host_gen_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlDeleteVertexArrays => {
                let f = resolve_host!("glDeleteVertexArrays", extern "C" fn(i32, *const u32));
                Self::host_delete_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                Ok(true)
            }
            GlesFuncId::GlBindVertexArray => {
                let f = resolve_host!("glBindVertexArray", extern "C" fn(u32));
                let array = cpu.reg(Reg::R0);
                self.current_vao = array;
                f(array);
                let _ = self.sync_driver_buffer_binding(cpu, 0x8893);
                let _ = self.sync_driver_buffer_binding(cpu, 0x8892);
                Ok(true)
            }
            GlesFuncId::GlGetStringi => {
                let name = cpu.reg(Reg::R0);
                let index = cpu.reg(Reg::R1);
                if let Some(&cached) = self.host_gl_indexed_strings.get(&(name, index)) {
                    cpu.set_reg(Reg::R0, cached);
                    return Ok(true);
                }
                let f = resolve_host!("glGetStringi", extern "C" fn(u32, u32) -> *const c_char);
                let ptr = f(name, index);
                if ptr.is_null() {
                    if name == GL_EXTENSIONS {
                        // Append software fallback extensions absent from the host driver list,
                        // keeping `glGetStringi` consistent with `glGetString(GL_EXTENSIONS)`.
                        let get_iv = resolve_host!(GlesFuncId::GlGetIntegerv as usize, "glGetIntegerv", extern "C" fn(u32, *mut i32));
                        let mut num_ext: i32 = 0;
                        get_iv(0x821D, &mut num_ext); // GL_NUM_EXTENSIONS
                        let driver_count = num_ext.max(0) as u32;
                        let mut extras: Vec<&'static [u8]> = Vec::new();
                        for (ext_name, ext_cstr) in [
                            ("GL_OES_compressed_ETC1_RGB8_texture", b"GL_OES_compressed_ETC1_RGB8_texture\0".as_slice()),
                            ("GL_IMG_texture_compression_pvrtc", b"GL_IMG_texture_compression_pvrtc\0".as_slice()),
                            ("GL_EXT_texture_compression_s3tc", b"GL_EXT_texture_compression_s3tc\0".as_slice()),
                            ("GL_EXT_texture_compression_dxt1", b"GL_EXT_texture_compression_dxt1\0".as_slice()),
                        ] {
                            if !self.host_supports_ext(ext_name) {
                                extras.push(ext_cstr);
                            }
                        }
                        let extra_idx = index.saturating_sub(driver_count) as usize;
                        if index >= driver_count && let Some(&bytes) = extras.get(extra_idx) {
                            let addr = self.alloc_guest_string(mem, bytes)?;
                            if addr != 0 {
                                self.host_gl_indexed_strings.insert((name, index), addr);
                            }
                            cpu.set_reg(Reg::R0, addr);
                            return Ok(true);
                        }
                    }
                    cpu.set_reg(Reg::R0, 0);
                } else {
                    let bytes = unsafe { CStr::from_ptr(ptr).to_bytes_with_nul() };
                    let addr = self.alloc_guest_string(mem, bytes)?;
                    if addr != 0 {
                        self.host_gl_indexed_strings.insert((name, index), addr);
                    }
                    cpu.set_reg(Reg::R0, addr);
                }
                Ok(true)
            }
            GlesFuncId::GlVertexAttribIPointer => {
                let f = resolve_host!(
                    "glVertexAttribIPointer",
                    extern "C" fn(u32, i32, u32, i32, *const c_void)
                );
                let index = cpu.reg(Reg::R0);
                let size = cpu.reg(Reg::R1) as i32;
                let ty = cpu.reg(Reg::R2);
                let stride = cpu.reg(Reg::R3) as i32;
                let ptr_val = mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0);
                let bound_vbo = self.current_bound_buffer(cpu, 0x8892);
                let host_ptr = if bound_vbo != 0 {
                    ptr_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, ptr_val)
                };
                f(index, size, ty, stride, host_ptr);
                Ok(true)
            }
            GlesFuncId::GlDrawArraysInstanced => {
                let f = resolve_host!("glDrawArraysInstanced", extern "C" fn(u32, i32, i32, i32));
                let mode = cpu.reg(Reg::R0);
                let first = cpu.reg(Reg::R1) as i32;
                let count = cpu.reg(Reg::R2) as i32;
                let instance_count = cpu.reg(Reg::R3) as i32;
                f(mode, first, count, instance_count);
                self.record_draw_call(mode, first, count);
                Ok(true)
            }
            GlesFuncId::GlDrawElementsInstanced => {
                let f = resolve_host!(
                    "glDrawElementsInstanced",
                    extern "C" fn(u32, i32, u32, *const c_void, i32)
                );
                let mode = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                let ty = cpu.reg(Reg::R2);
                let indices_val = cpu.reg(Reg::R3);
                let instance_count = mem.read_u32(GuestAddr::new(cpu.sp())).unwrap_or(0) as i32;
                let bound_ebo = self.current_bound_buffer(cpu, 0x8893);
                let host_ptr = if bound_ebo != 0 {
                    indices_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, indices_val)
                };
                f(mode, count, ty, host_ptr, instance_count);
                self.record_draw_call(mode, 0, count);
                Ok(true)
            }
            GlesFuncId::GlFlushMappedBufferRange => {
                let target = cpu.reg(Reg::R0);
                let offset = cpu.reg(Reg::R1) as i32;
                let length = cpu.reg(Reg::R2) as i32;
                if offset >= 0 && length > 0 {
                    let (_buf_id, key) = self.map_key(cpu, target);
                    if let Some(mapped) = self.mapped_buffers.get(&key).copied() {
                        if mapped.writable {
                            let off = offset as usize;
                            let end = off.saturating_add(length as usize).min(mapped.length);
                            if off < end {
                                let len = end - off;
                                let f = resolve_host!(186, "glBufferSubData", extern "C" fn(u32, isize, isize, *const c_void));
                                let src = Self::guest_ptr_const(mem, mapped.guest_addr.wrapping_add(off as u32));
                                if !src.is_null() {
                                    f(target, (mapped.offset + off) as isize, len as isize, src);
                                }
                            }
                        }
                    } else if let Some(fp) = self
                        .host
                        .resolve("glFlushMappedBufferRange")
                        .or_else(|| self.host.resolve("glFlushMappedBufferRangeEXT"))
                    {
                        let f: extern "C" fn(u32, isize, isize) = unsafe { std::mem::transmute(fp) };
                        f(target, offset as isize, length as isize);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGetBufferPointerv | GlesFuncId::GlExtGetBufferPointervQCOM => {
                let target = cpu.reg(Reg::R0);
                let pname = cpu.reg(Reg::R1);
                let params_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if params_ptr.as_u32() != 0 && pname == 0x88BD {
                    let (_buf_id, key) = self.map_key(cpu, target);
                    let guest_addr = self.mapped_buffers.get(&key).map(|m| m.guest_addr).unwrap_or(0);
                    mem.write_u32(params_ptr, guest_addr)?;
                }
                Ok(true)
            }
            GlesFuncId::GlGetUniformBlockIndex => {
                let f = resolve_host!("glGetUniformBlockIndex", extern "C" fn(u32, *const c_char) -> u32);
                let prog = cpu.reg(Reg::R0);
                let name_ptr = cpu.reg(Reg::R1);
                if name_ptr == 0 {
                    cpu.set_reg(Reg::R0, 0xFFFF_FFFF);
                    return Ok(true);
                }
                let name = self.read_guest_cstring(mem, GuestAddr::new(name_ptr))?;
                let idx = CString::new(name)
                    .map(|c| f(prog, c.as_ptr()))
                    .unwrap_or(0xFFFF_FFFF);
                cpu.set_reg(Reg::R0, idx);
                Ok(true)
            }
            GlesFuncId::GlGetActiveUniformBlockiv => {
                let f = resolve_host!("glGetActiveUniformBlockiv", extern "C" fn(u32, u32, u32, *mut i32));
                let prog = cpu.reg(Reg::R0);
                let block_idx = cpu.reg(Reg::R1);
                let pname = cpu.reg(Reg::R2);
                let params_addr = cpu.reg(Reg::R3);
                if Self::guest_range_accessible(mem, params_addr, 4) {
                    let ptr = Self::guest_ptr(mem, params_addr) as *mut i32;
                    if !ptr.is_null() {
                        f(prog, block_idx, pname, ptr);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGetActiveUniformBlockName => {
                let f = resolve_host!(
                    "glGetActiveUniformBlockName",
                    extern "C" fn(u32, u32, i32, *mut i32, *mut c_char)
                );
                let prog = cpu.reg(Reg::R0);
                let block_idx = cpu.reg(Reg::R1);
                let buf_size = cpu.reg(Reg::R2) as i32;
                let len_addr = cpu.reg(Reg::R3);
                let sp = GuestAddr::new(cpu.sp());
                let name_addr = mem.read_u32(sp)?;
                let len_ptr = if len_addr != 0 && Self::guest_range_accessible(mem, len_addr, 4) {
                    Self::guest_ptr(mem, len_addr) as *mut i32
                } else {
                    std::ptr::null_mut()
                };
                let name_ptr = if buf_size > 0 && Self::guest_range_accessible(mem, name_addr, buf_size as usize) {
                    Self::guest_ptr(mem, name_addr) as *mut c_char
                } else {
                    std::ptr::null_mut()
                };
                if !name_ptr.is_null() || !len_ptr.is_null() {
                    f(prog, block_idx, buf_size.max(0), len_ptr, name_ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlGetActiveUniformsiv => {
                let f = resolve_host!(
                    "glGetActiveUniformsiv",
                    extern "C" fn(u32, i32, *const u32, u32, *mut i32)
                );
                let prog = cpu.reg(Reg::R0);
                let count = cpu.reg(Reg::R1) as i32;
                let indices_addr = cpu.reg(Reg::R2);
                let pname = cpu.reg(Reg::R3);
                let sp = GuestAddr::new(cpu.sp());
                let params_addr = mem.read_u32(sp)?;
                if count > 0 {
                    let byte_len = (count as usize).saturating_mul(4);
                    if Self::guest_range_accessible(mem, indices_addr, byte_len)
                        && Self::guest_range_accessible(mem, params_addr, byte_len)
                    {
                        let idx_ptr = Self::guest_ptr_const(mem, indices_addr) as *const u32;
                        let out_ptr = Self::guest_ptr(mem, params_addr) as *mut i32;
                        if !idx_ptr.is_null() && !out_ptr.is_null() {
                            f(prog, count, idx_ptr, pname, out_ptr);
                        }
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGetUniformLocation => {
                let f = resolve_host!("glGetUniformLocation", extern "C" fn(u32, *const c_char) -> i32);
                let prog = cpu.reg(Reg::R0);
                let name = self.read_guest_cstring(mem, GuestAddr::new(cpu.reg(Reg::R1)))?;
                let loc = CString::new(name)
                    .map(|c| f(prog, c.as_ptr()))
                    .unwrap_or(-1);
                cpu.set_reg(Reg::R0, loc as u32);
                Ok(true)
            }
            GlesFuncId::GlGetAttribLocation => {
                let f = resolve_host!("glGetAttribLocation", extern "C" fn(u32, *const c_char) -> i32);
                let prog = cpu.reg(Reg::R0);
                let name = self.read_guest_cstring(mem, GuestAddr::new(cpu.reg(Reg::R1)))?;
                let loc = CString::new(name)
                    .map(|c| f(prog, c.as_ptr()))
                    .unwrap_or(-1);
                cpu.set_reg(Reg::R0, loc as u32);
                Ok(true)
            }
            GlesFuncId::GlUniform1i => {
                let f = resolve_host!("glUniform1i", extern "C" fn(i32, i32));
                f(cpu.reg(Reg::R0) as i32, cpu.reg(Reg::R1) as i32);
                Ok(true)
            }
            GlesFuncId::GlUniform1f => {
                let f = resolve_host!("glUniform1f", extern "C" fn(i32, f32));
                f(cpu.reg(Reg::R0) as i32, f32::from_bits(cpu.reg(Reg::R1)));
                Ok(true)
            }
            GlesFuncId::GlUniform2f => {
                let f = resolve_host!("glUniform2f", extern "C" fn(i32, f32, f32));
                f(
                    cpu.reg(Reg::R0) as i32,
                    f32::from_bits(cpu.reg(Reg::R1)),
                    f32::from_bits(cpu.reg(Reg::R2)),
                );
                Ok(true)
            }
            GlesFuncId::GlUniform3f => {
                let f = resolve_host!("glUniform3f", extern "C" fn(i32, f32, f32, f32));
                f(
                    cpu.reg(Reg::R0) as i32,
                    f32::from_bits(cpu.reg(Reg::R1)),
                    f32::from_bits(cpu.reg(Reg::R2)),
                    f32::from_bits(cpu.reg(Reg::R3)),
                );
                Ok(true)
            }
            GlesFuncId::GlUniform4f => {
                let f = resolve_host!("glUniform4f", extern "C" fn(i32, f32, f32, f32, f32));
                let sp = GuestAddr::new(cpu.sp());
                let v3 = f32::from_bits(mem.read_u32(sp)?);
                f(
                    cpu.reg(Reg::R0) as i32,
                    f32::from_bits(cpu.reg(Reg::R1)),
                    f32::from_bits(cpu.reg(Reg::R2)),
                    f32::from_bits(cpu.reg(Reg::R3)),
                    v3,
                );
                Ok(true)
            }
            GlesFuncId::GlUniform2fv => {
                let f = resolve_host!("glUniform2fv", extern "C" fn(i32, i32, *const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R2)) as *const f32;
                f(cpu.reg(Reg::R0) as i32, cpu.reg(Reg::R1) as i32, ptr);
                Ok(true)
            }
            GlesFuncId::GlUniform3fv => {
                let f = resolve_host!("glUniform3fv", extern "C" fn(i32, i32, *const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R2)) as *const f32;
                f(cpu.reg(Reg::R0) as i32, cpu.reg(Reg::R1) as i32, ptr);
                Ok(true)
            }
            GlesFuncId::GlUniform4fv => {
                let f = resolve_host!("glUniform4fv", extern "C" fn(i32, i32, *const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R2)) as *const f32;
                f(cpu.reg(Reg::R0) as i32, cpu.reg(Reg::R1) as i32, ptr);
                Ok(true)
            }
            GlesFuncId::GlUniformMatrix4fv => {
                let f = resolve_host!("glUniformMatrix4fv", extern "C" fn(i32, i32, u8, *const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R3)) as *const f32;
                f(
                    cpu.reg(Reg::R0) as i32,
                    cpu.reg(Reg::R1) as i32,
                    cpu.reg(Reg::R2) as u8,
                    ptr,
                );
                Ok(true)
            }
            GlesFuncId::GlGetError => {
                let f = resolve_host!("glGetError", extern "C" fn() -> u32);
                cpu.set_reg(Reg::R0, f());
                Ok(true)
            }
            GlesFuncId::GlGetFloatv => {
                let f = resolve_host!("glGetFloatv", extern "C" fn(u32, *mut f32));
                let pname = cpu.reg(Reg::R0);
                let guest_addr = cpu.reg(Reg::R1);
                let need_bytes = gl_get_value_count(pname) * 4;
                if Self::guest_range_accessible(mem, guest_addr, need_bytes) {
                    let ptr = Self::guest_ptr(mem, guest_addr) as *mut f32;
                    if !ptr.is_null() {
                        f(pname, ptr);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlIsEnabled => {
                let f = resolve_host!("glIsEnabled", extern "C" fn(u32) -> u32);
                cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0)));
                Ok(true)
            }
            GlesFuncId::GlIsTexture => {
                let f = resolve_host!("glIsTexture", extern "C" fn(u32) -> u32);
                cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0)));
                Ok(true)
            }
            GlesFuncId::GlLineWidth => {
                let f = resolve_host!("glLineWidth", extern "C" fn(f32));
                let width = f32::from_bits(cpu.reg(Reg::R0));
                f(width);
                Ok(true)
            }
            GlesFuncId::GlMultMatrixf => {
                let f = resolve_host!("glMultMatrixf", extern "C" fn(*const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R0)) as *const f32;
                if !ptr.is_null() {
                    f(ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlPointSize => {
                let f = resolve_host!("glPointSize", extern "C" fn(f32));
                let size = f32::from_bits(cpu.reg(Reg::R0));
                f(size);
                Ok(true)
            }
            GlesFuncId::GlPointSizePointerOES => {
                Ok(true)
            }
            GlesFuncId::GlMatrixMode => {
                let f = resolve_host!("glMatrixMode", extern "C" fn(u32));
                let mode = cpu.reg(Reg::R0);
                self.matrix_mode = mode;
                f(mode);
                Ok(true)
            }
            GlesFuncId::GlLoadIdentity => {
                let f = resolve_host!("glLoadIdentity", extern "C" fn());
                f();
                Ok(true)
            }
            GlesFuncId::GlLoadMatrixf => {
                let f = resolve_host!("glLoadMatrixf", extern "C" fn(*const f32));
                let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R0)) as *const f32;
                if !ptr.is_null() {
                    f(ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlPushMatrix => {
                let f = resolve_host!("glPushMatrix", extern "C" fn());
                f();
                Ok(true)
            }
            GlesFuncId::GlPopMatrix => {
                let f = resolve_host!("glPopMatrix", extern "C" fn());
                f();
                Ok(true)
            }
            GlesFuncId::GlOrthof => {
                let f = resolve_host!("glOrthof", extern "C" fn(f32, f32, f32, f32, f32, f32));
                let left = f32::from_bits(cpu.reg(Reg::R0));
                let right = f32::from_bits(cpu.reg(Reg::R1));
                let bottom = f32::from_bits(cpu.reg(Reg::R2));
                let top = f32::from_bits(cpu.reg(Reg::R3));
                let sp = GuestAddr::new(cpu.sp());
                let znear = f32::from_bits(mem.read_u32(sp)?);
                let zfar = f32::from_bits(mem.read_u32(sp.add(4))?);
                static ORTHO_LOG: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                if ORTHO_LOG.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
                    log_gles_warn(&format!(
                        "glOrthof(l={}, r={}, b={}, t={}, zn={}, zf={})",
                        left, right, bottom, top, znear, zfar
                    ));
                }
                f(left, right, bottom, top, znear, zfar);
                Ok(true)
            }
            GlesFuncId::GlFrustumf => {
                let f = resolve_host!("glFrustumf", extern "C" fn(f32, f32, f32, f32, f32, f32));
                let left = f32::from_bits(cpu.reg(Reg::R0));
                let right = f32::from_bits(cpu.reg(Reg::R1));
                let bottom = f32::from_bits(cpu.reg(Reg::R2));
                let top = f32::from_bits(cpu.reg(Reg::R3));
                let sp = GuestAddr::new(cpu.sp());
                let znear = f32::from_bits(mem.read_u32(sp)?);
                let zfar = f32::from_bits(mem.read_u32(sp.add(4))?);
                static FRUSTUM_LOG: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                if FRUSTUM_LOG.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 10 {
                    log_gles_warn(&format!(
                        "glFrustumf(l={}, r={}, b={}, t={}, zn={}, zf={})",
                        left, right, bottom, top, znear, zfar
                    ));
                }
                f(left, right, bottom, top, znear, zfar);
                Ok(true)
            }
            GlesFuncId::GlTranslatef => {
                let f = resolve_host!("glTranslatef", extern "C" fn(f32, f32, f32));
                let x = f32::from_bits(cpu.reg(Reg::R0));
                let y = f32::from_bits(cpu.reg(Reg::R1));
                let z = f32::from_bits(cpu.reg(Reg::R2));
                f(x, y, z);
                Ok(true)
            }
            GlesFuncId::GlScalef => {
                let f = resolve_host!("glScalef", extern "C" fn(f32, f32, f32));
                let x = f32::from_bits(cpu.reg(Reg::R0));
                let y = f32::from_bits(cpu.reg(Reg::R1));
                let z = f32::from_bits(cpu.reg(Reg::R2));
                f(x, y, z);
                Ok(true)
            }
            GlesFuncId::GlRotatef => {
                let f = resolve_host!("glRotatef", extern "C" fn(f32, f32, f32, f32));
                let angle = f32::from_bits(cpu.reg(Reg::R0));
                let x = f32::from_bits(cpu.reg(Reg::R1));
                let y = f32::from_bits(cpu.reg(Reg::R2));
                let z = f32::from_bits(cpu.reg(Reg::R3));
                f(angle, x, y, z);
                Ok(true)
            }
            GlesFuncId::GlEnableClientState => {
                let f = resolve_host!("glEnableClientState", extern "C" fn(u32));
                let array = cpu.reg(Reg::R0);
                self.client_states |= 1 << (array & 0x1F);
                f(array);
                Ok(true)
            }
            GlesFuncId::GlDisableClientState => {
                let f = resolve_host!("glDisableClientState", extern "C" fn(u32));
                let array = cpu.reg(Reg::R0);
                self.client_states &= !(1 << (array & 0x1F));
                f(array);
                Ok(true)
            }
            GlesFuncId::GlVertexPointer => {
                let f = resolve_host!("glVertexPointer", extern "C" fn(i32, u32, i32, *const c_void));
                let size = cpu.reg(Reg::R0) as i32;
                let ty = cpu.reg(Reg::R1);
                let stride = cpu.reg(Reg::R2) as i32;
                let pointer_val = cpu.reg(Reg::R3);
                let bound_vbo = self.sync_driver_buffer_binding(cpu, 0x8892);
                let host_pointer = if bound_vbo != 0 {
                    pointer_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, pointer_val)
                };
                if self.glcheck_enabled && self.total_draw_calls < 12 && bound_vbo == 0 && pointer_val != 0 {
                    let step = if stride > 0 { stride as u32 } else { (size.max(1) as u32) * 4 };
                    let mut verts = Vec::new();
                    for vi in 0..4u32 {
                        let base = pointer_val.wrapping_add(vi * step);
                        if ty == 0x1406 {
                            let x = f32::from_bits(mem.read_u32(GuestAddr::new(base)).unwrap_or(0));
                            let y = f32::from_bits(mem.read_u32(GuestAddr::new(base + 4)).unwrap_or(0));
                            let z = if size >= 3 {
                                f32::from_bits(mem.read_u32(GuestAddr::new(base + 8)).unwrap_or(0))
                            } else {
                                0.0
                            };
                            let extra = if step >= 24 {
                                let col = mem.read_u32(GuestAddr::new(base + 12)).unwrap_or(0);
                                let u = f32::from_bits(mem.read_u32(GuestAddr::new(base + 16)).unwrap_or(0));
                                let v = f32::from_bits(mem.read_u32(GuestAddr::new(base + 20)).unwrap_or(0));
                                format!(" c=0x{:08x} uv=({:.2},{:.2})", col, u, v)
                            } else {
                                String::new()
                            };
                            verts.push(format!("({:.1},{:.1},{:.1}{})", x, y, z, extra));
                        } else if ty == 0x1402 {
                            let x = mem.read_u32(GuestAddr::new(base)).unwrap_or(0) as i32 as i16;
                            let y = (mem.read_u32(GuestAddr::new(base)).unwrap_or(0) >> 16) as i16;
                            verts.push(format!("s({},{})", x, y));
                        }
                    }
                    let mut obj_info = String::new();
                    if (pointer_val & 0xFFF) == 0x154 {
                        let obj = pointer_val - 0x154;
                        let isa = mem.read_u32(GuestAddr::new(obj)).unwrap_or(0);
                        let name_ptr = if isa != 0 { mem.read_u32(GuestAddr::new(isa + 8)).unwrap_or(0) } else { 0 };
                        let mut cname = String::new();
                        if name_ptr != 0 {
                            for i in 0..32 {
                                if let Ok(b) = mem.read_u8(GuestAddr::new(name_ptr + i)) {
                                    if b == 0 { break; }
                                    cname.push(b as char);
                                }
                            }
                        }
                        let peer = mem.read_u32(GuestAddr::new(pointer_val + 4)).unwrap_or(0);
                        let peer_isa = if peer > 0x70000000 && peer < 0x80000000 { mem.read_u32(GuestAddr::new(peer)).unwrap_or(0) } else { 0 };
                        obj_info = format!(" obj=0x{:08x}({}) peer=0x{:08x}(isa=0x{:08x})", obj, cname, peer, peer_isa);
                    }
                    log_gles_warn(&format!(
                        "glVertexPointer(sz={}, ty=0x{:x}, stride={}, ptr=0x{:08x}){} v0..3=[{}]",
                        size, ty, stride, pointer_val, obj_info, verts.join(", ")
                    ));
                }
                f(size, ty, stride, host_pointer);
                Ok(true)
            }
            GlesFuncId::GlColorPointer => {
                let f = resolve_host!("glColorPointer", extern "C" fn(i32, u32, i32, *const c_void));
                let size = cpu.reg(Reg::R0) as i32;
                let ty = cpu.reg(Reg::R1);
                let stride = cpu.reg(Reg::R2) as i32;
                let pointer_val = cpu.reg(Reg::R3);
                let bound_vbo = self.sync_driver_buffer_binding(cpu, 0x8892);
                let host_pointer = if bound_vbo != 0 {
                    pointer_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, pointer_val)
                };
                f(size, ty, stride, host_pointer);
                Ok(true)
            }
            GlesFuncId::GlTexCoordPointer => {
                let f = resolve_host!("glTexCoordPointer", extern "C" fn(i32, u32, i32, *const c_void));
                let size = cpu.reg(Reg::R0) as i32;
                let ty = cpu.reg(Reg::R1);
                let stride = cpu.reg(Reg::R2) as i32;
                let pointer_val = cpu.reg(Reg::R3);
                let bound_vbo = self.sync_driver_buffer_binding(cpu, 0x8892);
                let host_pointer = if bound_vbo != 0 {
                    pointer_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, pointer_val)
                };
                f(size, ty, stride, host_pointer);
                Ok(true)
            }
            GlesFuncId::GlNormalPointer => {
                let f = resolve_host!("glNormalPointer", extern "C" fn(u32, i32, *const c_void));
                let ty = cpu.reg(Reg::R0);
                let stride = cpu.reg(Reg::R1) as i32;
                let pointer_val = cpu.reg(Reg::R2);
                let bound_vbo = self.sync_driver_buffer_binding(cpu, 0x8892);
                let host_pointer = if bound_vbo != 0 {
                    pointer_val as usize as *const c_void
                } else {
                    Self::guest_ptr_const(mem, pointer_val)
                };
                f(ty, stride, host_pointer);
                Ok(true)
            }
            GlesFuncId::GlAlphaFunc => {
                let f = resolve_host!("glAlphaFunc", extern "C" fn(u32, f32));
                let func = cpu.reg(Reg::R0);
                let ref_val = f32::from_bits(cpu.reg(Reg::R1));
                f(func, ref_val);
                Ok(true)
            }
            GlesFuncId::GlColor4f => {
                let f = resolve_host!("glColor4f", extern "C" fn(f32, f32, f32, f32));
                let r = f32::from_bits(cpu.reg(Reg::R0));
                let g = f32::from_bits(cpu.reg(Reg::R1));
                let b = f32::from_bits(cpu.reg(Reg::R2));
                let a = f32::from_bits(cpu.reg(Reg::R3));
                f(r, g, b, a);
                Ok(true)
            }
            GlesFuncId::GlColor4ub => {
                let f = resolve_host!("glColor4ub", extern "C" fn(u8, u8, u8, u8));
                let r = cpu.reg(Reg::R0) as u8;
                let g = cpu.reg(Reg::R1) as u8;
                let b = cpu.reg(Reg::R2) as u8;
                let a = cpu.reg(Reg::R3) as u8;
                f(r, g, b, a);
                Ok(true)
            }
            GlesFuncId::GlClientActiveTexture => {
                let f = resolve_host!("glClientActiveTexture", extern "C" fn(u32));
                let tex = cpu.reg(Reg::R0);
                self.client_active_texture = tex;
                f(tex);
                Ok(true)
            }
            GlesFuncId::GlShadeModel => {
                let f = resolve_host!("glShadeModel", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            GlesFuncId::GlTexEnvf => {
                let f = resolve_host!("glTexEnvf", extern "C" fn(u32, u32, f32));
                let target = cpu.reg(Reg::R0);
                let pname = cpu.reg(Reg::R1);
                let param = f32::from_bits(cpu.reg(Reg::R2));
                f(target, pname, param);
                Ok(true)
            }
            GlesFuncId::GlTexEnvi => {
                let f = resolve_host!("glTexEnvi", extern "C" fn(u32, u32, i32));
                let target = cpu.reg(Reg::R0);
                let pname = cpu.reg(Reg::R1);
                let param = cpu.reg(Reg::R2) as i32;
                f(target, pname, param);
                Ok(true)
            }
            GlesFuncId::GlReadPixels => {
                let f = resolve_host!("glReadPixels", extern "C" fn(i32, i32, i32, i32, u32, u32, *mut c_void));
                let x = cpu.reg(Reg::R0) as i32;
                let y = cpu.reg(Reg::R1) as i32;
                let width = cpu.reg(Reg::R2) as i32;
                let height = cpu.reg(Reg::R3) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let format = mem.read_u32(sp)?;
                let ty = mem.read_u32(sp.add(4))?;
                let pixels_addr = mem.read_u32(sp.add(8))?;
                let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EB, pixels_addr) as *mut c_void;
                if self.current_bound_buffer(cpu, 0x88EB) != 0 || !ptr.is_null() {
                    f(x, y, width, height, format, ty, ptr);
                }
                self.record_glcheck("glReadPixels");
                Ok(true)
            }
            GlesFuncId::GlBindAttribLocation => {
                let f = resolve_host!("glBindAttribLocation", extern "C" fn(u32, u32, *const c_char));
                let prog = cpu.reg(Reg::R0);
                let index = cpu.reg(Reg::R1);
                let name = self.read_guest_cstring(mem, GuestAddr::new(cpu.reg(Reg::R2)))?;
                if let Ok(c) = CString::new(name) {
                    f(prog, index, c.as_ptr());
                }
                Ok(true)
            }
            GlesFuncId::GlCompressedTexImage2D => {
                let f = resolve_host!("glCompressedTexImage2D", extern "C" fn(u32, i32, u32, i32, i32, i32, i32, *const c_void));
                let target = cpu.reg(Reg::R0);
                let level = cpu.reg(Reg::R1) as i32;
                let internalformat = cpu.reg(Reg::R2);
                let width = cpu.reg(Reg::R3) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let height = mem.read_u32(sp)? as i32;
                let border = mem.read_u32(sp.add(4))? as i32;
                let image_size = mem.read_u32(sp.add(8))? as i32;
                let data_addr = mem.read_u32(sp.add(12))?;
                let needs_fallback = !self.host_supports_compressed_format(internalformat);
                const MAX_COMPRESSED_TEX_BYTES: usize = 64 * 1024 * 1024;
                if needs_fallback
                    && self.current_bound_buffer(cpu, 0x88EC) == 0
                    && width > 0
                    && height > 0
                    && image_size > 0
                    && (image_size as usize) <= MAX_COMPRESSED_TEX_BYTES
                    && data_addr != 0
                    && Self::guest_range_accessible(mem, data_addr, image_size as usize)
                {
                    let mut raw = vec![0u8; image_size as usize];
                    if mem.read_bytes(GuestAddr::new(data_addr), &mut raw).is_ok() {
                        if let Some(decoded) = crate::tex_decode::decode_compressed_texture(
                            internalformat,
                            &raw,
                            width as usize,
                            height as usize,
                        ) {
                            let tex_fn = resolve_host!(
                                GlesFuncId::GlTexImage2D as usize,
                                "glTexImage2D",
                                extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)
                            );
                            let upload_ifmt = if crate::tex_decode::is_srgb_compressed_format(internalformat)
                                && self.host.resolve("glTexStorage2D").is_some()
                            {
                                0x8C43i32 // GL_SRGB8_ALPHA8
                            } else {
                                GL_RGBA as i32
                            };
                            tex_fn(
                                target,
                                level,
                                upload_ifmt,
                                decoded.width as i32,
                                decoded.height as i32,
                                0,
                                GL_RGBA,
                                GL_UNSIGNED_BYTE,
                                decoded.rgba.as_ptr() as *const c_void,
                            );
                            self.record_glcheck("glCompressedTexImage2D(fallback)");
                            return Ok(true);
                        }
                    }
                }
                let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, data_addr);
                f(target, level, internalformat, width, height, border, image_size, ptr);
                self.record_glcheck("glCompressedTexImage2D");
                Ok(true)
            }
            GlesFuncId::GlTexSubImage2D => {
                let f = resolve_host!(
                    "glTexSubImage2D",
                    extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)
                );
                let sp = GuestAddr::new(cpu.sp());
                let width = mem.read_u32(sp)? as i32;
                let height = mem.read_u32(sp.add(4))? as i32;
                let format = mem.read_u32(sp.add(8))?;
                let ty = mem.read_u32(sp.add(12))?;
                let pixels_addr = mem.read_u32(sp.add(16))?;
                let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, pixels_addr);
                f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, cpu.reg(Reg::R2) as i32, cpu.reg(Reg::R3) as i32, width, height, format, ty, ptr);
                self.record_glcheck("glTexSubImage2D");
                Ok(true)
            }
            GlesFuncId::GlCompressedTexSubImage2D => {
                let f = resolve_host!(
                    "glCompressedTexSubImage2D",
                    extern "C" fn(u32, i32, i32, i32, i32, i32, u32, i32, *const c_void)
                );
                let target = cpu.reg(Reg::R0);
                let level = cpu.reg(Reg::R1) as i32;
                let xoffset = cpu.reg(Reg::R2) as i32;
                let yoffset = cpu.reg(Reg::R3) as i32;
                let sp = GuestAddr::new(cpu.sp());
                let width = mem.read_u32(sp)? as i32;
                let height = mem.read_u32(sp.add(4))? as i32;
                let format = mem.read_u32(sp.add(8))?;
                let image_size = mem.read_u32(sp.add(12))? as i32;
                let data_addr = mem.read_u32(sp.add(16))?;
                let needs_fallback = !self.host_supports_compressed_format(format);
                if needs_fallback
                    && self.current_bound_buffer(cpu, 0x88EC) == 0
                    && width > 0
                    && height > 0
                    && image_size > 0
                    && (image_size as usize) <= 64 * 1024 * 1024
                    && data_addr != 0
                    && Self::guest_range_accessible(mem, data_addr, image_size as usize)
                {
                    let mut raw = vec![0u8; image_size as usize];
                    if mem.read_bytes(GuestAddr::new(data_addr), &mut raw).is_ok()
                        && let Some(decoded) = crate::tex_decode::decode_compressed_texture(format, &raw, width as usize, height as usize)
                    {
                        let sub_fn = resolve_host!(
                            GlesFuncId::GlTexSubImage2D as usize,
                            "glTexSubImage2D",
                            extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void)
                        );
                        sub_fn(target, level, xoffset, yoffset, decoded.width as i32, decoded.height as i32, GL_RGBA, GL_UNSIGNED_BYTE, decoded.rgba.as_ptr() as *const c_void);
                        return Ok(true);
                    }
                }
                let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, data_addr);
                f(target, level, xoffset, yoffset, width, height, format, image_size, ptr);
                Ok(true)
            }
            GlesFuncId::GlCopyTexImage2D => {
                let f = resolve_host!("glCopyTexImage2D", extern "C" fn(u32, i32, u32, i32, i32, i32, i32, i32));
                let sp = GuestAddr::new(cpu.sp());
                f(
                    cpu.reg(Reg::R0),
                    cpu.reg(Reg::R1) as i32,
                    cpu.reg(Reg::R2),
                    cpu.reg(Reg::R3) as i32,
                    mem.read_u32(sp)? as i32,
                    mem.read_u32(sp.add(4))? as i32,
                    mem.read_u32(sp.add(8))? as i32,
                    mem.read_u32(sp.add(12))? as i32,
                );
                Ok(true)
            }
            GlesFuncId::GlTexStorage2D => {
                let raw_fmt = cpu.reg(Reg::R2);
                let storage_fmt = self.storage_format_for_upload(raw_fmt);
                if let Some(fp) = self.host.resolve("glTexStorage2D").or_else(|| self.host.resolve("glTexStorage2DEXT")) {
                    let f: extern "C" fn(u32, i32, u32, i32, i32) = unsafe { std::mem::transmute(fp) };
                    let height = mem.read_u32(GuestAddr::new(cpu.sp()))? as i32;
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, storage_fmt, cpu.reg(Reg::R3) as i32, height);
                }
                Ok(true)
            }
            GlesFuncId::GlTexImage3D => {
                if let Some(fp) = self.host.resolve("glTexImage3D").or_else(|| self.host.resolve("glTexImage3DOES")) {
                    let f: extern "C" fn(u32, i32, i32, i32, i32, i32, i32, u32, u32, *const c_void) =
                        unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    let height = mem.read_u32(sp)? as i32;
                    let depth = mem.read_u32(sp.add(4))? as i32;
                    let border = mem.read_u32(sp.add(8))? as i32;
                    let format = mem.read_u32(sp.add(12))?;
                    let ty = mem.read_u32(sp.add(16))?;
                    let pixels_addr = mem.read_u32(sp.add(20))?;
                    let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, pixels_addr);
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, cpu.reg(Reg::R2) as i32, cpu.reg(Reg::R3) as i32, height, depth, border, format, ty, ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlCompressedTexImage3D => {
                if let Some(fp) = self.host.resolve("glCompressedTexImage3D").or_else(|| self.host.resolve("glCompressedTexImage3DOES")) {
                    let f: extern "C" fn(u32, i32, u32, i32, i32, i32, i32, i32, *const c_void) =
                        unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    let height = mem.read_u32(sp)? as i32;
                    let depth = mem.read_u32(sp.add(4))? as i32;
                    let border = mem.read_u32(sp.add(8))? as i32;
                    let image_size = mem.read_u32(sp.add(12))? as i32;
                    let data_addr = mem.read_u32(sp.add(16))?;
                    let ptr = self.resolve_pixel_ptr_const(cpu, mem, 0x88EC, data_addr);
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, cpu.reg(Reg::R2), cpu.reg(Reg::R3) as i32, height, depth, border, image_size, ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlGetProgramBinary => {
                let len_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if let Some(fp) = self.host.resolve("glGetProgramBinary").or_else(|| self.host.resolve("glGetProgramBinaryOES")) {
                    let f: extern "C" fn(u32, i32, *mut i32, *mut u32, *mut c_void) = unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    let fmt_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                    let bin_addr = mem.read_u32(sp)?;
                    let buf_size = cpu.reg(Reg::R1) as i32;
                    let mut out_len: i32 = 0;
                    let mut out_fmt: u32 = 0;
                    let bin_ptr = Self::guest_ptr(mem, bin_addr);
                    if !bin_ptr.is_null() && buf_size > 0 && Self::guest_range_accessible(mem, bin_addr, buf_size as usize) {
                        f(cpu.reg(Reg::R0), buf_size, &mut out_len, &mut out_fmt, bin_ptr);
                    }
                    if len_ptr.as_u32() != 0 {
                        mem.write_u32(len_ptr, out_len.max(0) as u32)?;
                    }
                    if fmt_ptr.as_u32() != 0 {
                        mem.write_u32(fmt_ptr, out_fmt)?;
                    }
                } else if len_ptr.as_u32() != 0 {
                    mem.write_u32(len_ptr, 0)?;
                }
                Ok(true)
            }
            GlesFuncId::GlProgramBinary => {
                if let Some(fp) = self.host.resolve("glProgramBinary").or_else(|| self.host.resolve("glProgramBinaryOES")) {
                    let f: extern "C" fn(u32, u32, *const c_void, i32) = unsafe { std::mem::transmute(fp) };
                    let len = cpu.reg(Reg::R3) as i32;
                    let ptr = Self::guest_ptr_const(mem, cpu.reg(Reg::R2));
                    if !ptr.is_null() && len > 0 {
                        f(cpu.reg(Reg::R0), cpu.reg(Reg::R1), ptr, len);
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlDrawElementsBaseVertexOES => {
                if let Some(fp) = self.host.resolve("glDrawElementsBaseVertexOES").or_else(|| self.host.resolve("glDrawElementsBaseVertex")) {
                    let f: extern "C" fn(u32, i32, u32, *const c_void, i32) = unsafe { std::mem::transmute(fp) };
                    let base_vertex = mem.read_u32(GuestAddr::new(cpu.sp()))? as i32;
                    let idx_val = cpu.reg(Reg::R3);
                    let ptr = if self.current_bound_buffer(cpu, 0x8893) != 0 {
                        idx_val as usize as *const c_void
                    } else {
                        Self::guest_ptr_const(mem, idx_val)
                    };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, cpu.reg(Reg::R2), ptr, base_vertex);
                    self.total_draw_calls += 1;
                }
                Ok(true)
            }
            GlesFuncId::GlDrawElementsInstancedBaseVertexOES => {
                if let Some(fp) = self.host.resolve("glDrawElementsInstancedBaseVertexOES").or_else(|| self.host.resolve("glDrawElementsInstancedBaseVertex")) {
                    let f: extern "C" fn(u32, i32, u32, *const c_void, i32, i32) = unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    let instance_count = mem.read_u32(sp)? as i32;
                    let base_vertex = mem.read_u32(sp.add(4))? as i32;
                    let idx_val = cpu.reg(Reg::R3);
                    let ptr = if self.current_bound_buffer(cpu, 0x8893) != 0 {
                        idx_val as usize as *const c_void
                    } else {
                        Self::guest_ptr_const(mem, idx_val)
                    };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32, cpu.reg(Reg::R2), ptr, instance_count, base_vertex);
                    self.total_draw_calls += 1;
                }
                Ok(true)
            }
            GlesFuncId::GlCreateShaderProgramv => {
                if let Some(fp) = self.host.resolve("glCreateShaderProgramv").or_else(|| self.host.resolve("glCreateShaderProgramvEXT")) {
                    let f: extern "C" fn(u32, i32, *const *const c_char) -> u32 = unsafe { std::mem::transmute(fp) };
                    let count = (cpu.reg(Reg::R1) as i32).max(0) as usize;
                    let arr_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                    let mut cstrs = Vec::with_capacity(count);
                    if arr_ptr.as_u32() != 0 {
                        for i in 0..count.min(256) {
                            let s_addr = GuestAddr::new(mem.read_u32(arr_ptr.add((i as u32) * 4))?);
                            if s_addr.as_u32() != 0 {
                                let s = self.read_guest_cstring(mem, s_addr)?;
                                if let Ok(c) = CString::new(s) {
                                    cstrs.push(c);
                                }
                            }
                        }
                    }
                    let ptrs: Vec<*const c_char> = cstrs.iter().map(|c| c.as_ptr()).collect();
                    cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0), ptrs.len() as i32, ptrs.as_ptr()));
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
                Ok(true)
            }
            GlesFuncId::GlBlitFramebuffer => {
                if let Some(fp) = self.host.resolve("glBlitFramebuffer").or_else(|| self.host.resolve("glBlitFramebufferNV")) {
                    let f: extern "C" fn(i32, i32, i32, i32, i32, i32, i32, i32, u32, u32) = unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    f(
                        cpu.reg(Reg::R0) as i32,
                        cpu.reg(Reg::R1) as i32,
                        cpu.reg(Reg::R2) as i32,
                        cpu.reg(Reg::R3) as i32,
                        mem.read_u32(sp)? as i32,
                        mem.read_u32(sp.add(4))? as i32,
                        mem.read_u32(sp.add(8))? as i32,
                        mem.read_u32(sp.add(12))? as i32,
                        mem.read_u32(sp.add(16))?,
                        mem.read_u32(sp.add(20))?,
                    );
                }
                Ok(true)
            }
            GlesFuncId::GlDrawBuffers => {
                if let Some(fp) = self.host.resolve("glDrawBuffers").or_else(|| self.host.resolve("glDrawBuffersEXT")) {
                    let f: extern "C" fn(i32, *const u32) = unsafe { std::mem::transmute(fp) };
                    let n = (cpu.reg(Reg::R0) as i32).max(0) as usize;
                    let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                    let mut bufs = Vec::with_capacity(n.min(16));
                    if ptr.as_u32() != 0 {
                        for i in 0..n.min(16) {
                            bufs.push(mem.read_u32(ptr.add((i as u32) * 4))?);
                        }
                        f(bufs.len() as i32, bufs.as_ptr());
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlFenceSync => {
                if let Some(fp) = self.host.resolve("glFenceSync").or_else(|| self.host.resolve("glFenceSyncAPPLE")) {
                    let f: extern "C" fn(u32, u32) -> u64 = unsafe { std::mem::transmute(fp) };
                    let sync_ptr = f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                    let guest_id = if sync_ptr == 0 {
                        0
                    } else {
                        let id = self.next_egl_handle;
                        self.next_egl_handle = self.next_egl_handle.wrapping_add(1).max(0x1001);
                        self.host_egl_handles.insert(id, sync_ptr);
                        id
                    };
                    cpu.set_reg(Reg::R0, guest_id);
                } else {
                    cpu.set_reg(Reg::R0, 0);
                }
                Ok(true)
            }
            GlesFuncId::GlDeleteSync => {
                let guest_id = cpu.reg(Reg::R0);
                if let Some(host_ptr) = self.host_egl_handles.remove(&guest_id)
                    && let Some(fp) = self.host.resolve("glDeleteSync").or_else(|| self.host.resolve("glDeleteSyncAPPLE"))
                {
                    let f: extern "C" fn(u64) = unsafe { std::mem::transmute(fp) };
                    f(host_ptr);
                }
                Ok(true)
            }
            GlesFuncId::GlGetVertexAttribPointerv => {
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if out_ptr.as_u32() != 0 {
                    if let Some(fp) = self.host.resolve("glGetVertexAttribPointerv") {
                        let f: extern "C" fn(u32, u32, *mut *mut c_void) = unsafe { std::mem::transmute(fp) };
                        let mut p: *mut c_void = std::ptr::null_mut();
                        f(cpu.reg(Reg::R0), cpu.reg(Reg::R1), &mut p);
                        // Truncating a real host pointer would lie to the guest; report offset only when small.
                        let v = if (p as usize) <= u32::MAX as usize { p as u32 } else { 0 };
                        mem.write_u32(out_ptr, v)?;
                    } else {
                        mem.write_u32(out_ptr, 0)?;
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlIsVertexArray => {
                if let Some(fp) = self.host.resolve("glIsVertexArray").or_else(|| self.host.resolve("glIsVertexArrayOES")) {
                    let f: extern "C" fn(u32) -> u8 = unsafe { std::mem::transmute(fp) };
                    cpu.set_reg(Reg::R0, f(cpu.reg(Reg::R0)) as u32);
                } else {
                    cpu.set_reg(Reg::R0, u32::from(self.vaos.contains(&cpu.reg(Reg::R0))));
                }
                Ok(true)
            }
            GlesFuncId::GlTransformFeedbackVaryings => {
                if let Some(fp) = self.host.resolve("glTransformFeedbackVaryings") {
                    let f: extern "C" fn(u32, i32, *const *const c_char, u32) = unsafe { std::mem::transmute(fp) };
                    let count = (cpu.reg(Reg::R1) as i32).max(0) as usize;
                    let arr_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                    let mut cstrs = Vec::with_capacity(count.min(256));
                    if arr_ptr.as_u32() != 0 {
                        for i in 0..count.min(256) {
                            let s_addr = GuestAddr::new(mem.read_u32(arr_ptr.add((i as u32) * 4))?);
                            if s_addr.as_u32() != 0 {
                                let s = self.read_guest_cstring(mem, s_addr)?;
                                if let Ok(c) = CString::new(s) {
                                    cstrs.push(c);
                                }
                            }
                        }
                        let ptrs: Vec<*const c_char> = cstrs.iter().map(|c| c.as_ptr()).collect();
                        f(cpu.reg(Reg::R0), ptrs.len() as i32, ptrs.as_ptr(), cpu.reg(Reg::R3));
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGetUniformIndices => {
                if let Some(fp) = self.host.resolve("glGetUniformIndices") {
                    let f: extern "C" fn(u32, i32, *const *const c_char, *mut u32) = unsafe { std::mem::transmute(fp) };
                    let count = (cpu.reg(Reg::R1) as i32).max(0) as usize;
                    let arr_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                    let out_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                    if arr_ptr.as_u32() != 0 && out_ptr.as_u32() != 0 && count <= 1024 {
                        let mut cstrs = Vec::with_capacity(count);
                        for i in 0..count {
                            let s_addr = GuestAddr::new(mem.read_u32(arr_ptr.add((i as u32) * 4))?);
                            let s = if s_addr.as_u32() != 0 { self.read_guest_cstring(mem, s_addr)? } else { String::new() };
                            cstrs.push(CString::new(s).unwrap_or_else(|_| CString::new("").unwrap()));
                        }
                        let ptrs: Vec<*const c_char> = cstrs.iter().map(|c| c.as_ptr()).collect();
                        let mut indices = vec![0xFFFF_FFFFu32; count];
                        f(cpu.reg(Reg::R0), count as i32, ptrs.as_ptr(), indices.as_mut_ptr());
                        for (i, idx) in indices.into_iter().enumerate() {
                            mem.write_u32(out_ptr.add((i as u32) * 4), idx)?;
                        }
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlMultiDrawElementsEXT => {
                if let Some(fp) = self.host.resolve("glMultiDrawElementsEXT") {
                    let f: extern "C" fn(u32, *const i32, u32, *const *const c_void, i32) = unsafe { std::mem::transmute(fp) };
                    let mode = cpu.reg(Reg::R0);
                    let count_ptr = GuestAddr::new(cpu.reg(Reg::R1));
                    let ty = cpu.reg(Reg::R2);
                    let indices_ptr = GuestAddr::new(cpu.reg(Reg::R3));
                    let primcount = (mem.read_u32(GuestAddr::new(cpu.sp()))? as i32).max(0) as usize;
                    if count_ptr.as_u32() != 0 && indices_ptr.as_u32() != 0 && primcount <= 4096 {
                        let ebo_bound = self.current_bound_buffer(cpu, 0x8893) != 0;
                        let mut counts = Vec::with_capacity(primcount);
                        let mut host_ptrs = Vec::with_capacity(primcount);
                        for i in 0..primcount {
                            counts.push(mem.read_u32(count_ptr.add((i as u32) * 4))? as i32);
                            let g_idx = mem.read_u32(indices_ptr.add((i as u32) * 4))?;
                            host_ptrs.push(if ebo_bound {
                                g_idx as usize as *const c_void
                            } else {
                                Self::guest_ptr_const(mem, g_idx)
                            });
                        }
                        f(mode, counts.as_ptr(), ty, host_ptrs.as_ptr(), primcount as i32);
                        self.total_draw_calls += primcount as u64;
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlGenQueriesEXT => {
                let n = cpu.reg(Reg::R0);
                let ptr = GuestAddr::new(cpu.reg(Reg::R1));
                if let Some(fp) = self.host.resolve("glGenQueriesEXT").or_else(|| self.host.resolve("glGenQueries")) {
                    let f: extern "C" fn(i32, *mut u32) = unsafe { std::mem::transmute(fp) };
                    Self::host_gen_ids(mem, n, ptr, f)?;
                } else if ptr.as_u32() != 0 {
                    for i in 0..n {
                        let id = self.next_query_id;
                        self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
                        mem.write_u32(ptr.add(i * 4), id)?;
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlDeleteQueriesEXT => {
                if let Some(fp) = self.host.resolve("glDeleteQueriesEXT").or_else(|| self.host.resolve("glDeleteQueries")) {
                    let f: extern "C" fn(i32, *const u32) = unsafe { std::mem::transmute(fp) };
                    Self::host_delete_ids(mem, cpu.reg(Reg::R0), GuestAddr::new(cpu.reg(Reg::R1)), f)?;
                }
                Ok(true)
            }
            GlesFuncId::GlBeginQueryEXT => {
                if let Some(fp) = self.host.resolve("glBeginQueryEXT").or_else(|| self.host.resolve("glBeginQuery")) {
                    let f: extern "C" fn(u32, u32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1));
                }
                Ok(true)
            }
            GlesFuncId::GlEndQueryEXT => {
                if let Some(fp) = self.host.resolve("glEndQueryEXT").or_else(|| self.host.resolve("glEndQuery")) {
                    let f: extern "C" fn(u32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0));
                }
                Ok(true)
            }
            GlesFuncId::GlGetQueryObjectui64vEXT => {
                let out_ptr = GuestAddr::new(cpu.reg(Reg::R2));
                if out_ptr.as_u32() != 0 {
                    if let Some(fp) = self.host.resolve("glGetQueryObjectui64vEXT") {
                        let f: extern "C" fn(u32, u32, *mut u64) = unsafe { std::mem::transmute(fp) };
                        let mut val = 0u64;
                        f(cpu.reg(Reg::R0), cpu.reg(Reg::R1), &mut val);
                        mem.write_u32(out_ptr, val as u32)?;
                        mem.write_u32(out_ptr.add(4), (val >> 32) as u32)?;
                    } else {
                        mem.write_u32(out_ptr, 0)?;
                        mem.write_u32(out_ptr.add(4), 0)?;
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlDiscardFramebufferEXT => {
                if let Some(fp) = self.host.resolve("glDiscardFramebufferEXT").or_else(|| self.host.resolve("glInvalidateFramebuffer")) {
                    let f: extern "C" fn(u32, i32, *const u32) = unsafe { std::mem::transmute(fp) };
                    let count = (cpu.reg(Reg::R1) as i32).max(0) as usize;
                    let ptr = GuestAddr::new(cpu.reg(Reg::R2));
                    if ptr.as_u32() != 0 && count <= 32 {
                        let mut atts = Vec::with_capacity(count);
                        for i in 0..count {
                            atts.push(mem.read_u32(ptr.add((i as u32) * 4))?);
                        }
                        f(cpu.reg(Reg::R0), atts.len() as i32, atts.as_ptr());
                    }
                }
                Ok(true)
            }
            GlesFuncId::GlCopyImageSubDataOES => {
                if let Some(fp) = self.host.resolve("glCopyImageSubDataOES").or_else(|| self.host.resolve("glCopyImageSubDataEXT")) {
                    let f: extern "C" fn(u32, u32, i32, i32, i32, i32, u32, u32, i32, i32, i32, i32, i32, i32, i32) =
                        unsafe { std::mem::transmute(fp) };
                    let sp = GuestAddr::new(cpu.sp());
                    f(
                        cpu.reg(Reg::R0), cpu.reg(Reg::R1), cpu.reg(Reg::R2) as i32, cpu.reg(Reg::R3) as i32,
                        mem.read_u32(sp)? as i32, mem.read_u32(sp.add(4))? as i32,
                        mem.read_u32(sp.add(8))?, mem.read_u32(sp.add(12))?,
                        mem.read_u32(sp.add(16))? as i32, mem.read_u32(sp.add(20))? as i32,
                        mem.read_u32(sp.add(24))? as i32, mem.read_u32(sp.add(28))? as i32,
                        mem.read_u32(sp.add(32))? as i32, mem.read_u32(sp.add(36))? as i32,
                        mem.read_u32(sp.add(40))? as i32,
                    );
                }
                Ok(true)
            }
            GlesFuncId::GlPatchParameteriOES => {
                if let Some(fp) = self.host.resolve("glPatchParameteriOES").or_else(|| self.host.resolve("glPatchParameteriEXT")) {
                    let f: extern "C" fn(u32, i32) = unsafe { std::mem::transmute(fp) };
                    f(cpu.reg(Reg::R0), cpu.reg(Reg::R1) as i32);
                }
                Ok(true)
            }
            GlesFuncId::GlBlendBarrierKHR => {
                if let Some(fp) = self.host.resolve("glBlendBarrierKHR").or_else(|| self.host.resolve("glBlendBarrier")) {
                    let f: extern "C" fn() = unsafe { std::mem::transmute(fp) };
                    f();
                }
                Ok(true)
            }
            GlesFuncId::GlDebugMessageCallbackKHR => {
                // Strictly refuse to forward a guest callback pointer to the native GL driver.
                self.guest_debug_callback = cpu.reg(Reg::R0);
                self.guest_debug_user_param = cpu.reg(Reg::R1);
                Ok(true)
            }
            GlesFuncId::GlDebugMessageControlKHR
            | GlesFuncId::GlDebugMessageInsertKHR
            | GlesFuncId::GlObjectLabelKHR
            | GlesFuncId::GlPushDebugGroupKHR
            | GlesFuncId::GlPopDebugGroupKHR => Ok(true),
            GlesFuncId::GlGenerateMipmap => {
                let f = resolve_host!("glGenerateMipmap", extern "C" fn(u32));
                f(cpu.reg(Reg::R0));
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

impl SymbolResolver for GlesBridge {
    fn resolve(&self, name: &str) -> Option<GuestAddr> {
        self.symbol_table.get(name).copied()
    }
}
