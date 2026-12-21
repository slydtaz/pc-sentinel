import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ToastProvider, TooltipProvider } from '../../components/ui';
import { TasksProvider, ThemeProvider } from '../../app/providers';
import { AppsScreen } from './AppsScreen';

function renderApps() {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <TooltipProvider>
          <TasksProvider>
            <AppsScreen />
          </TasksProvider>
        </TooltipProvider>
      </ToastProvider>
    </ThemeProvider>,
  );
}

describe('AppsScreen', () => {
  it('filtra o inventário e mostra estado vazio dentro da lista quando nada corresponde', async () => {
    renderApps();
    await waitFor(() => expect(screen.getByText('Steam')).toBeInTheDocument());
    expect(screen.getAllByText(/somente leitura/i).length).toBeGreaterThanOrEqual(1);

    const search = screen.getByLabelText('Buscar aplicativos por nome, editor ou versão');
    fireEvent.change(search, { target: { value: 'zzzz-inexistente' } });
    expect(screen.getByText('Nenhum aplicativo corresponde à busca')).toBeInTheDocument();
    expect(screen.queryByText('Steam')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Limpar busca' }));
    await waitFor(() => expect(screen.getByText('Steam')).toBeInTheDocument());
  });
});
