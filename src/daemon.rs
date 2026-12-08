use anyhow::Result;

#[cfg(unix)]
pub fn daemonize(log_path: &str) -> Result<()> {
    use anyhow::Context;
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if pid > 0 {
            // 父进程立即退出，子进程被 init 收养
            std::process::exit(0);
        }
        if libc::setsid() < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }

    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("打开日志文件失败: {}", log_path))?;
    let devnull = std::fs::File::open("/dev/null")?;
    unsafe {
        libc::dup2(devnull.as_raw_fd(), libc::STDIN_FILENO);
        libc::dup2(log.as_raw_fd(), libc::STDOUT_FILENO);
        libc::dup2(log.as_raw_fd(), libc::STDERR_FILENO);
    }
    // 保持文件描述符存活，直到进程结束
    std::mem::forget(log);
    std::mem::forget(devnull);
    Ok(())
}

#[cfg(windows)]
pub fn daemonize(log_path: &str) -> Result<()> {
    use anyhow::Context;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let exe = std::env::current_exe().context("获取可执行文件路径失败")?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--daemon")
        .collect();
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .with_context(|| format!("打开日志文件失败: {}", log_path))?;
    let log_err = log.try_clone()?;

    Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("启动后台进程失败")?;

    std::process::exit(0);
}

#[cfg(not(any(unix, windows)))]
pub fn daemonize(_log_path: &str) -> Result<()> {
    Err(anyhow::anyhow!("当前平台不支持 --daemon"))
}
