//! Tarefas em background com log e cancelamento.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

#[derive(Clone, Default)]
pub struct TaskCtx {
    cancel: Arc<AtomicBool>,
    logs: Arc<Mutex<Vec<String>>>,
    done: Arc<AtomicBool>,
}

impl TaskCtx {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn log(&self, msg: impl Into<String>) {
        let text = msg.into();
        crate::core::log::log_info(&text);
        if let Ok(mut v) = self.logs.lock() {
            v.push(text);
        }
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    pub fn drain_logs(&self) -> Vec<String> {
        if let Ok(mut v) = self.logs.lock() {
            std::mem::take(&mut *v)
        } else {
            Vec::new()
        }
    }
}

/// Executa `f` numa thread e devolve o contexto + canal com o resultado.
pub fn spawn_task<F, T>(name: &'static str, f: F) -> (TaskCtx, mpsc::Receiver<Result<T, String>>)
where
    F: FnOnce(TaskCtx) -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    let ctx = TaskCtx::new();
    let (tx, rx) = mpsc::channel();
    let ctx2 = ctx.clone();
    let _ = thread::Builder::new()
        .name(format!("task-{name}"))
        .spawn(move || {
            let res = f(ctx2.clone());
            if let Err(e) = &res {
                ctx2.log(format!("Erro: {e}"));
            }
            ctx2.done.store(true, Ordering::SeqCst);
            let _ = tx.send(res);
        });
    (ctx, rx)
}

/// Executa uma tarefa de forma sincrona (testes / chamadas curtas).
pub fn run_sync<T, F: FnOnce(TaskCtx) -> Result<T, String>>(f: F) -> Result<T, String> {
    let ctx = TaskCtx::new();
    let r = f(ctx.clone());
    ctx.done.store(true, Ordering::SeqCst);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn task_runs_and_sends_result() {
        let (ctx, rx) = spawn_task("teste", |c| {
            c.log("ola");
            Ok(42)
        });
        let r = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(r, 42);
        assert!(ctx.is_done());
    }

    #[test]
    fn task_cancel_sets_flag() {
        let ctx = TaskCtx::new();
        assert!(!ctx.cancelled());
        ctx.cancel();
        assert!(ctx.cancelled());
        ctx.log("linha");
        assert_eq!(ctx.drain_logs(), vec!["linha".to_string()]);
    }
}
