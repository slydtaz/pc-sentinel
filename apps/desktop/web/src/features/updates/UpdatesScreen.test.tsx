import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { TasksProvider, ThemeProvider } from '../../app/providers';
import { UpdatesScreen } from './UpdatesScreen';

function renderUpdates() {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <TooltipProvider>
          <TasksProvider>
            <UpdatesScreen admin={true} />
          </TasksProvider>
        </TooltipProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('UpdatesScreen', () => {
  it('mostra versões e ações seguras disponíveis', async () => {
    renderUpdates();

    await waitFor(() => expect(screen.getAllByText('TronScript').length).toBeGreaterThan(0));

    expect(screen.getByRole('button', { name: /Atualizar Tron/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Atualizar app/i })).toBeInTheDocument();
    expect(screen.getByText(/SHA-256 e confirmação digitada/i)).toBeInTheDocument();
  });

  it('verifica versões sem baixar nem aplicar nada', async () => {
    renderUpdates();

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Verificar agora/i })).toBeInTheDocument(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Verificar agora/i }));

    await waitFor(() =>
      expect(screen.getByText(/Última verificação atualizada/i)).toBeInTheDocument(),
    );
    expect(screen.getByText(/Tron e PC Sentinel usam seus fluxos oficiais/i)).toBeInTheDocument();
  });
});
