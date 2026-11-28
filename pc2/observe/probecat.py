"""Probe catalogue: which parser/decoder entry points are probed and what stage each maps to.

Each entry: (probe_name, device_lib_path, demangled-name regex, stage, note).
The regex is matched against the DEMANGLED symbol (from .dynsym or MiniDebugInfo .symtab).
If several symbols match, the one with the largest st_size wins (this skips 4-byte CFI
jump stubs such as `android::Sniff` whose body is `android::Sniff (.cfi)`).

Stage mapping (see PREDICATES.md):
  PARSED        container / header parse of attacker bytes (sniff, readMetaData, read_header)
  DECODER_INIT  decoder component created / initialised for a stream
  DECODED       pixel / sample data decoded (getPixels, start_decompress, C2 process)
  THUMBNAIL     explicit frame/thumbnail extraction helpers
Per-row / per-frame helpers (jpeg_read_scanlines, png_read_row, pvmp3_framedecoder) are
deliberately NOT probed: they fire thousands of times per item and add overhead without
adding stage information.
"""
from __future__ import annotations

SYS = "/system/lib64"
MEDIA_EXT = "/apex/com.android.media/lib64/extractors"
SWC = "/apex/com.android.media.swcodec/lib64"
MEDIA_APEX = "/apex/com.android.media/lib64"

C2_PROCESS = r"^android::C2Soft\w+::process\(std::__1::unique_ptr<C2Work"


def _c2(lib, short):
    p = f"{SWC}/libcodec2_soft_{lib}.so"
    return [
        (f"c2_{short}_oninit", p, r"^android::C2Soft\w+::onInit\(\)", "DECODER_INIT", "Codec2 component onInit"),
        (f"c2_{short}_initdec", p, r"^android::C2Soft\w+::initDecoder\(\)", "DECODER_INIT", "Codec2 decoder init"),
        (f"c2_{short}_process", p, C2_PROCESS, "DECODED", "Codec2 work item processed (frame/audio buffer)"),
    ]


# Emulator (goldfish) hardware-backed Codec2 decoders, hosted by
# android.hardware.media.c2@1.0-service-goldfish (u:r:mediacodec:s0). Seen in main1 logcat as
# c2.goldfish.h264.decoder / c2.goldfish.vp9.decoder (C2GoldfishAvcDec / C2GoldfishVpxDec), but
# never probed in the recorded data. These libraries live on /vendor; if a library or symbol is
# missing the entry stays resolved=False and is simply not registered (see build_probes).
GF = "/vendor/lib64"


def _gf(lib, short):
    p = f"{GF}/libcodec2_goldfish_{lib}.so"
    return [
        (f"c2_gf{short}_oninit", p, r"^android::C2Goldfish\w+::onInit\(\)", "DECODER_INIT", "goldfish Codec2 onInit"),
        (f"c2_gf{short}_initdec", p, r"^android::C2Goldfish\w+::(initDecoder|init\w*)\(", "DECODER_INIT",
         "goldfish decoder init"),
        (f"c2_gf{short}_process", p, r"^android::C2Goldfish\w+::process\(std::__1::unique_ptr<C2Work", "DECODED",
         "goldfish Codec2 work item processed"),
    ]


def _ext(lib, short, extra):
    p = f"{MEDIA_EXT}/lib{lib}extractor.so"
    out = [(f"ext_{short}_sniff", p, r"^android::Sniff(FLAC)?\(", "PARSED", "extractor sniff (reads header bytes)")]
    out += [(f"ext_{short}_{n}", p, rx, "PARSED", note) for n, rx, note in extra]
    return out


CATALOGUE = [
    # ---------------------------------------------------------------- images: libjpeg/libpng
    ("jpeg_read_header", f"{SYS}/libjpeg.so", r"^jpeg_read_header$", "PARSED", "libjpeg-turbo header parse"),
    ("jpeg_start_decompress", f"{SYS}/libjpeg.so", r"^jpeg_start_decompress$", "DECODED", "libjpeg-turbo start decode"),
    ("png_read_info", f"{SYS}/libpng.so", r"^png_read_info$", "PARSED", "libpng header/chunk parse"),
    # ---------------------------------------------------------------- Skia codecs in libhwui
    ("sk_codec_make", f"{SYS}/libhwui.so", r"^SkCodec::MakeFromStream\(.*SkSpan", "PARSED", "Skia codec sniff/dispatch"),
    ("sk_jpeg_make", f"{SYS}/libhwui.so", r"^SkJpegCodec::MakeFromStream\(", "PARSED", "SkJpegCodec header"),
    ("sk_png_readheader", f"{SYS}/libhwui.so", r"^read_header\(SkStream\*, SkPngChunkReader\*", "PARSED", "SkPngCodec read_header"),
    ("sk_webp_make", f"{SYS}/libhwui.so", r"^SkWebpCodec::MakeFromStream\(", "PARSED", "SkWebpCodec header"),
    ("sk_heif_make", f"{SYS}/libhwui.so", r"^SkHeifCodec::MakeFromStream\(", "PARSED", "SkHeifCodec header (HEIF/AVIF via libheif)"),
    ("sk_gif_make", f"{SYS}/libhwui.so", r"^SkGifDecoder::MakeFromStream\(", "PARSED", "Skia GIF (Wuffs) header"),
    ("sk_wuffs_ctor", f"{SYS}/libhwui.so", r"^SkWuffsCodec::SkWuffsCodec\(", "PARSED", "SkWuffsCodec constructed"),
    ("sk_bmp_make", f"{SYS}/libhwui.so", r"^SkBmpCodec::MakeFromStream\(", "PARSED", "SkBmpCodec header"),
    ("sk_ico_make", f"{SYS}/libhwui.so", r"^SkIcoCodec::MakeFromStream\(", "PARSED", "SkIcoCodec header"),
    ("sk_raw_make", f"{SYS}/libhwui.so", r"^SkRawCodec::MakeFromStream\(", "PARSED", "SkRawCodec (DNG) header"),
    ("sk_avif_make", f"{SYS}/libhwui.so", r"^Sk(Crabby)?AvifCodec::MakeFromStream\(", "PARSED", "Skia AVIF codec"),
    ("sk_jpeg_getpixels", f"{SYS}/libhwui.so", r"^SkJpegCodec::onGetPixels\(", "DECODED", "JPEG pixel decode"),
    ("sk_png_getpixels", f"{SYS}/libhwui.so", r"^SkPngCodec::onGetPixels\(", "DECODED", "PNG pixel decode"),
    ("sk_png_incr", f"{SYS}/libhwui.so", r"^SkPngCodec::onStartIncrementalDecode\(", "DECODED", "PNG incremental decode"),
    ("sk_webp_getpixels", f"{SYS}/libhwui.so", r"^SkWebpCodec::onGetPixels\(", "DECODED", "WebP pixel decode"),
    ("sk_heif_getpixels", f"{SYS}/libhwui.so", r"^SkHeifCodec::onGetPixels\(", "DECODED", "HEIF pixel decode"),
    ("sk_wuffs_getpixels", f"{SYS}/libhwui.so", r"^SkWuffsCodec::onGetPixels\(", "DECODED", "GIF pixel decode"),
    ("hwui_imagedecoder_decode", f"{SYS}/libhwui.so", r"^android::ImageDecoder::decode\(void\*", "DECODED", "android::ImageDecoder::decode (ImageDecoder / thumbnails)"),
    ("bitmapfactory_dodecode", f"{SYS}/libhwui.so", r"^doDecode\(_JNIEnv\*", "PARSED", "BitmapFactory doDecode (also entered for inJustDecodeBounds, so PARSED not DECODED)"),
    ("jni_imagedecoder_create_fd", f"{SYS}/libhwui.so", r"^ImageDecoder_nCreateFd\(", "PARSED", "ImageDecoder.createSource(fd) JNI"),
    ("jni_imagedecoder_decodebitmap", f"{SYS}/libhwui.so", r"^ImageDecoder_nDecodeBitmap\(", "DECODED", "ImageDecoder.decodeBitmap JNI"),
    # ---------------------------------------------------------------- EXIF / HEIF helpers
    ("exif_data_load", f"{SYS}/libexif.so", r"^exif_data_load_data$", "PARSED", "libexif EXIF parse"),
    ("heif_decoder_init", f"{SYS}/libheif.so", r"^android::HeifDecoderImpl::init\(", "DECODER_INIT", "HeifDecoderImpl::init"),
    ("heif_decoder_decode", f"{SYS}/libheif.so", r"^android::HeifDecoderImpl::decode\(", "DECODED", "HeifDecoderImpl::decode"),
    # ---------------------------------------------------------------- extractor framework
    ("extsvc_make_extractor", f"{SYS}/libmediaextractorservice.so", r"^android::MediaExtractorService::makeExtractor\(", "PARSED", "media.extractor makeExtractor (binder entry)"),
    ("extfactory_create", f"{SYS}/libstagefright.so", r"^android::MediaExtractorFactory::CreateFromService\(", "PARSED", "MediaExtractorFactory::CreateFromService (sniff all)"),
    ("smr_setdatasource", f"{SYS}/libmediaplayerservice.so", r"^android::StagefrightMetadataRetriever::setDataSource\(.*unique_fd|^android::StagefrightMetadataRetriever::setDataSource\(int", "PARSED", "MetadataRetriever setDataSource(fd)"),
    ("smr_parsemetadata", f"{SYS}/libmediaplayerservice.so", r"^android::StagefrightMetadataRetriever::parseMetaData\(", "PARSED", "MetadataRetriever parseMetaData"),
    ("smr_getframeattime", f"{SYS}/libmediaplayerservice.so", r"^android::StagefrightMetadataRetriever::getFrameAtTime\(", "THUMBNAIL", "video frame extraction"),
    ("smr_getimageatindex", f"{SYS}/libmediaplayerservice.so", r"^android::StagefrightMetadataRetriever::getImageAtIndex\(", "THUMBNAIL", "HEIF/still image extraction"),
    ("smr_extractalbumart", f"{SYS}/libmediaplayerservice.so", r"^android::StagefrightMetadataRetriever::extractAlbumArt\(", "THUMBNAIL", "embedded album art"),
    ("framedecoder_init", f"{SYS}/libstagefright.so", r"^android::FrameDecoder::init\(", "DECODER_INIT", "FrameDecoder::init (thumbnail decoder)"),
    ("framedecoder_extract", f"{SYS}/libstagefright.so", r"^android::FrameDecoder::extractFrame\(", "THUMBNAIL", "FrameDecoder::extractFrame"),
    ("mediacodec_init", f"{SYS}/libstagefright.so", r"^android::MediaCodec::init\(", "DECODER_INIT", "MediaCodec::init (codec created)"),
    ("ccodec_allocate", f"{SYS}/libsfplugin_ccodec.so", r"^android::CCodec::allocate\(", "DECODER_INIT", "CCodec::allocate (Codec2 component)"),
    ("jni_mmr_setdatasourcefd", f"{SYS}/libmedia_jni.so", r"^android_media_MediaMetadataRetriever_setDataSourceFD\(", "PARSED", "MediaMetadataRetriever.setDataSource(fd) JNI"),
    ("jni_mmr_getframeattime", f"{SYS}/libmedia_jni.so", r"^android_media_MediaMetadataRetriever_getFrameAtTime\(", "THUMBNAIL", "MediaMetadataRetriever.getFrameAtTime JNI"),
    ("jni_mmr_embeddedpicture", f"{SYS}/libmedia_jni.so", r"^android_media_MediaMetadataRetriever_getEmbeddedPicture\(", "THUMBNAIL", "MediaMetadataRetriever.getEmbeddedPicture JNI"),
    ("jni_mmr_thumbimage", f"{SYS}/libmedia_jni.so", r"^android_media_MediaMetadataRetriever_getThumbnailImageAtIndex\(", "THUMBNAIL", "getThumbnailImageAtIndex JNI"),
    ("jni_mediaextractor_setds", f"{SYS}/libmedia_jni.so", r"^android::JMediaExtractor::setDataSource\(", "PARSED", "MediaExtractor.setDataSource JNI"),
    # ---------------------------------------------------------------- extractor plugins (APEX)
    *_ext("mp4", "mp4", [("readmeta", r"^android::MPEG4Extractor::readMetaData\(\)", "MPEG4Extractor::readMetaData"),
                         ("thumbsample", r"^android::SampleTable::findThumbnailSample\(", "SampleTable::findThumbnailSample (THUMB)")]),
    *_ext("mp3", "mp3", [("ctor", r"^android::MP3Extractor::MP3Extractor\(", "MP3Extractor ctor (ID3/frame sync)")]),
    *_ext("ogg", "ogg", [("init", r"^android::MyOggExtractor::init\(\)", "MyOggExtractor::init")]),
    *_ext("mkv", "mkv", [("ctor", r"^android::MatroskaExtractor::MatroskaExtractor\(", "MatroskaExtractor ctor"),
                         ("findthumbs", r"^android::MatroskaExtractor::findThumbnails\(", "MatroskaExtractor::findThumbnails")]),
    *_ext("wav", "wav", [("init", r"^android::WAVExtractor::init\(\)", "WAVExtractor::init")]),
    *_ext("flac", "flac", [("ctor", r"^android::FLACExtractor::FLACExtractor\(", "FLACExtractor ctor")]),
    *_ext("aac", "aac", [("ctor", r"^android::AACExtractor::AACExtractor\(", "AACExtractor ctor")]),
    # ---------------------------------------------------------------- Codec2 software decoders (APEX)
    *_c2("avcdec", "avc"), *_c2("hevcdec", "hevc"), *_c2("vp9dec", "vp9"), *_c2("vp8dec", "vp8"),
    *_c2("av1dec_gav1", "av1gav1"), *_c2("av1dec_dav1d", "av1dav1d"),
    *_c2("opusdec", "opus"), *_c2("aacdec", "aac"), *_c2("mp3dec", "mp3"),
    *_c2("vorbisdec", "vorbis"), *_c2("flacdec", "flac"),
    # ---------------------------------------------------------------- goldfish (emulator) decoders
    # c2.android.aac.decoder is the APEX soft decoder above (c2_aac_*, fires in media.swcodec).
    *_gf("avcdec", "avc"), *_gf("hevcdec", "hevc"), *_gf("vp9dec", "vp9"), *_gf("vp8dec", "vp8"),
]

# Probe names whose stage is THUMBNAIL even though they live in a PARSED-ish list above.
STAGE_OVERRIDE = {"ext_mp4_thumbsample": "THUMBNAIL", "ext_mkv_findthumbs": "THUMBNAIL"}
