import { Component, type ErrorInfo, type ReactNode } from 'react';
import { ErrorState } from '../components/ui/primitives';

type Props = {
  children: ReactNode;
};

type State = {
  hasError: boolean;
  message: string;
};

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: unknown): State {
    const message = error instanceof Error ? error.message : 'Erro inesperado na interface.';
    return { hasError: true, message };
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    console.error('PC Sentinel UI error boundary:', error, info);
  }

  private handleRetry = () => {
    this.setState({ hasError: false, message: '' });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div className="ui-error-boundary" role="alert">
          <ErrorState
            title="Algo deu errado na interface"
            description={this.state.message || 'A tela encontrou um erro inesperado. Tente novamente para recarregar esta área.'}
            onRetry={this.handleRetry}
          />
        </div>
      );
    }

    return this.props.children;
  }
}
