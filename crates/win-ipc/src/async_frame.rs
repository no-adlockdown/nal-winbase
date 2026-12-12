use super::{validate_length_for, Frame, FrameError, PREFIX_BYTES};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub(super) async fn read_frame_with_timeout(
    reader: &mut (impl AsyncRead + Unpin),
    wait: Duration,
    version: u8,
) -> Result<Frame, FrameError> {
    timeout(wait, read_frame(reader, version))
        .await
        .map_err(|_| timed_out())?
}

pub(super) async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
    version: u8,
) -> Result<Frame, FrameError> {
    let length = read_prefix(reader, version).await?;
    read_body(reader, version, length).await
}

pub(super) async fn read_prefix(
    reader: &mut (impl AsyncRead + Unpin),
    version: u8,
) -> Result<usize, FrameError> {
    let mut prefix = [0u8; PREFIX_BYTES];
    reader.read_exact(&mut prefix).await?;
    validate_length_for(u32::from_le_bytes(prefix) as usize, version)
}

pub(super) async fn read_body(
    reader: &mut (impl AsyncRead + Unpin),
    version: u8,
    validated_length: usize,
) -> Result<Frame, FrameError> {
    let mut body = vec![0; validated_length];
    reader.read_exact(&mut body).await?;
    Frame::from_body_for(body, version)
}

pub(super) async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    frame: &Frame,
) -> io::Result<()> {
    writer
        .write_all(&(frame.body.len() as u32).to_le_bytes())
        .await?;
    writer.write_all(&frame.body).await
}

pub(super) fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "named pipe deadline expired")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PROTOCOL_VERSION;
    use tokio::io::duplex;

    #[tokio::test]
    async fn internal_v2_rejects_invalid_prefixes_and_partial_io() {
        use crate::{INTERNAL_V2_VERSION, MAX_INTERNAL_V2_FRAME_BYTES};
        let version = INTERNAL_V2_VERSION;
        let wait = Duration::from_millis(10);
        for len in [0, MAX_INTERNAL_V2_FRAME_BYTES + 1] {
            let (mut writer, mut reader) = duplex(4);
            writer.write_all(&(len as u32).to_le_bytes()).await.unwrap();
            let error = read_frame_with_timeout(&mut reader, wait, version)
                .await
                .unwrap_err();
            assert!(matches!(
                error,
                FrameError::InvalidLength(0) | FrameError::V2Oversize(_)
            ));
        }
        let (mut writer, mut reader) = duplex(10);
        writer.write_all(&[4, 0, 0, 0, 2, 1]).await.unwrap();
        let error = read_frame_with_timeout(&mut reader, wait, version)
            .await
            .unwrap_err();
        assert!(matches!(error, FrameError::Io(e) if e.kind() == io::ErrorKind::TimedOut));
        let (mut writer, mut reader) = duplex(4);
        writer.write_all(&[4, 0]).await.unwrap();
        drop(writer);
        let error = read_frame_with_timeout(&mut reader, wait, version)
            .await
            .unwrap_err();
        assert!(matches!(error, FrameError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof));
    }

    #[tokio::test]
    async fn reads_split_frames_and_times_out_after_partial_body() {
        let (mut writer, mut reader) = duplex(4);
        let frame = Frame::json(&"NAL").unwrap();
        let (result, actual) = tokio::join!(
            write_frame(&mut writer, &frame),
            read_frame_with_timeout(&mut reader, Duration::from_secs(1), PROTOCOL_VERSION),
        );
        result.unwrap();
        assert_eq!(actual.unwrap(), frame);

        writer.write_all(&[3, 0, 0, 0]).await.unwrap();
        let result =
            read_frame_with_timeout(&mut reader, Duration::from_millis(10), PROTOCOL_VERSION).await;
        assert!(
            matches!(result, Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
    }
}
