import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { TasksProvider, ThemeProvider } from '../../app/providers';
import { BoosterScreen } from './BoosterScreen';

function renderBooster(admin = false) {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <TooltipProvider>
          <TasksProvider>
            <BoosterScreen admin={admin} />
          </TasksProvider>
        </TooltipProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('BoosterScreen — inicialização HKLM', () => {
  it('exige confirmação digitada antes de alterar item de inicialização em HKLM', async () => {
    renderBooster();

    await waitFor(() => expect(screen.getByText('OneDrive')).toBeInTheDocument());

    const switchSeguranca = screen.getByLabelText(
      /Habilitar Windows Security notification|Desabilitar Windows Security notification/,
    );
    fireEvent.click(switchSeguranca);

    const confirmar = screen.getByRole('button', { name: /Habilitar item|Desabilitar item/ });
    await waitFor(() => expect(confirmar).toBeInTheDocument());
    expect(confirmar).toBeDisabled();

    const campo = screen.getByLabelText(/Digite CONFIRMAR para continuar/i);
    fireEvent.change(campo, { target: { value: 'CONFIRMAR' } });
    expect(confirmar).toBeEnabled();
    fireEvent.click(confirmar);

    await waitFor(() => expect(screen.getByText('Estado de inicialização atualizado')).toBeInTheDocument());
  });
});
