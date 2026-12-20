//! Janela em primeiro plano (Windows).
//!
//! O `ViewportBuilder` ja pede a janela maximizada e ativa, mas alguns
//! ambientes (explorador, outra janela maximizada) deixam o app em segundo
//! plano. Aqui uma thread curta espera a janela do processo atual aparecer e
//! a traz para frente.
//!
//! Nada aqui bloqueia a UI: a thread e curta e so espera a janela existir.

use std::time::Duration;

/// Traz a janela do processo atual para frente e maximizada.
///
/// Seguro para chamar em qualquer momento: se a janela nao aparecer (por
/// exemplo, em modo headless), a thread simplesmente desiste.
pub fn bring_to_front() {
    #[cfg(windows)]
    {
        let pid = std::process::id();
        let _ = std::thread::Builder::new()
            .name("pcs-focus".into())
            .spawn(move || {
                // Espera a janela aparecer (ate ~10 s).
                for _ in 0..100 {
                    if let Some(hwnd) = find_window_by_pid(pid) {
                        unsafe {
                            use windows_sys::Win32::UI::WindowsAndMessaging::{
                                BringWindowToTop, SetForegroundWindow, ShowWindow, SW_MAXIMIZE,
                            };
                            let _ = ShowWindow(hwnd, SW_MAXIMIZE);
                            let _ = BringWindowToTop(hwnd);
                            let _ = SetForegroundWindow(hwnd);
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
    }
    #[cfg(not(windows))]
    {
        let _ = Duration::from_millis(0);
    }
}

/// Procura a janela visivel do processo informado (Windows).
#[cfg(windows)]
fn find_window_by_pid(pid: u32) -> Option<windows_sys::Win32::Foundation::HWND> {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
    };

    static FOUND: AtomicIsize = AtomicIsize::new(0);

    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let pid_alvo = lparam as u32;
        let mut dono = 0u32;
        GetWindowThreadProcessId(hwnd, &mut dono);
        if dono == pid_alvo && IsWindowVisible(hwnd) != 0 {
            FOUND.store(hwnd as isize, Ordering::Relaxed);
            return 0; // para a enumeração
        }
        1 // continua
    }

    FOUND.store(0, Ordering::Relaxed);
    unsafe {
        EnumWindows(Some(callback), pid as LPARAM);
    }
    let v = FOUND.load(Ordering::Relaxed);
    if v == 0 {
        None
    } else {
        Some(v as HWND)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chamar_funcao_de_foco_nao_panca() {
        // Em ambiente de teste nao ha janela do processo: a funcao deve
        // simplesmente nao fazer nada (e nao travar o teste).
        bring_to_front();
    }
}
