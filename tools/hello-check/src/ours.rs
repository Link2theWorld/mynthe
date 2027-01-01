//! 让我们自己的两套握手也连本机端口，录下来。

use hello::Hello;
use hello::reality::Reality;
use tokio::net::{TcpListener, TcpStream};

use crate::Outcome;
use crate::chrome::{NAME, first_record};

async fn pair() -> Outcome<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let (ours, theirs) = tokio::join!(TcpStream::connect(addr), listener.accept());
    Ok((ours.map_err(|e| e.to_string())?, theirs.map_err(|e| e.to_string())?.0))
}

pub async fn reality(times: usize) -> Outcome<Vec<Vec<u8>>> {
    let hello = Hello::load(None).map_err(|e| e.to_string())?;
    // 随便一把合法的公钥，只为走完发送这一步。
    let key = hello::tls13::share::X25519Key::generate().and_then(|k| k.public());
    let server = Reality {
        public_key: key.map_err(|e| e.to_string())?,
        short_id: [1, 2, 3, 4, 5, 6, 7, 8],
        server_name: NAME.into(),
    };
    let mut out = Vec::new();
    for _ in 0..times {
        let (ours, mut theirs) = pair().await?;
        let read = async {
            let record = first_record(&mut theirs).await;
            drop(theirs);
            record
        };
        let (_, record) = tokio::join!(server.connect(ours.into(), &hello.shape), read);
        out.push(record.ok_or("REALITY 没有发出握手")?);
    }
    Ok(out)
}

pub async fn browser(times: usize) -> Outcome<Vec<Vec<u8>>> {
    let hello = Hello::load(None).map_err(|e| e.to_string())?;
    let browser = hello.browser().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for _ in 0..times {
        let (ours, mut theirs) = pair().await?;
        let read = async {
            let record = first_record(&mut theirs).await;
            drop(theirs);
            record
        };
        let (_, record) = tokio::join!(browser.connect(NAME, ours), read);
        out.push(record.ok_or("Naive 没有发出握手")?);
    }
    Ok(out)
}
