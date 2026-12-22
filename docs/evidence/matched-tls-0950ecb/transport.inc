
// Diagnostic overlay in a disposable copy only. Observe plaintext read sizes,
// never buffer contents. Pending polls need their own markers.
pub(crate) struct ReadProbe<R>(pub(crate) R);
impl<R: AsyncRead + Unpin> AsyncRead for ReadProbe<R> {
    #[inline(never)]
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let before = dst.filled().len();
        eprintln!("READ begin {}", dst.remaining());
        let result = std::pin::Pin::new(&mut self.get_mut().0).poll_read(cx, dst);
        match &result {
            Poll::Ready(Ok(())) => eprintln!("READ end {}", dst.filled().len() - before),
            Poll::Ready(Err(_)) => eprintln!("READ error"),
            Poll::Pending => eprintln!("READ pending"),
        }
        result
    }
}

// Fixed, public padding for the two setup exchanges. No Spiral framing,
// record authentication, KEM, signing or application key schedule.
pub async fn control(io: Transport) -> Result<()> {
    let mut tls = io.io;
    for (body, response) in [(106, 980), (1192, 72)] {
        ReadProbe(&mut tls).read_exact(&mut [0u8; 40]).await?;
        ReadProbe(&mut tls).read_exact(&mut vec![0u8; body]).await?;
        tls.write_all(&vec![b'P'; response]).await?;
        tls.flush().await?;
    }
    let (reader, mut writer) = tokio::io::split(tls);
    let mut reader = ReadProbe(reader);
    for body in [80, 17] {
        let mut data = vec![0u8; 40 + body];
        reader.read_exact(&mut data[..40]).await?;
        reader.read_exact(&mut data[40..]).await?;
        writer.write_all(&data).await?;
        writer.flush().await?;
    }
    writer.shutdown().await?;
    if reader.read(&mut [0u8; 1]).await? != 0 {
        return Err(Error::Input);
    }
    Ok(())
}
